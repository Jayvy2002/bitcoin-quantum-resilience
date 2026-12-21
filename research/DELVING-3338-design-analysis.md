# Design analysis: Delving #3338 (P2MR + SHRINCS, P-521 option, leaf versions, Tripwire)

**Tracking:** [issue #33](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/33) · **Input to:** step (d) of [docs/ROADMAP.md](../docs/ROADMAP.md) (issue #39).
**Evidence registers:** [SOURCES.md](SOURCES.md#delving-3338-design-analysis-33) (new pins `S140`–`S149`) · [CLAIMS.md](CLAIMS.md#delving-3338-design-analysis-33) (new rows `C280`–`C299`).
**Baseline:** [WATCH-2026-12-07-leaf-types.md](WATCH-2026-12-07-leaf-types.md) (issue #24), [THREAT_MODEL.md](../docs/THREAT_MODEL.md), [ADR 0002](../docs/decisions/0002-verification-first.md).
**Sources read:** 2026-12-21 UTC.

> **Non-selection and non-safety notice.** No output design, leaf architecture, disabling policy, curve or signature scheme is selected here. Nothing here is a security claim or a consensus specification. No script, signature, node or external benchmark was executed. Independent human expert review ([gates G2 and G5](../security/README.md)) remains required.

**Labels.** *Verified fact* means that the pinned text says it, or that arithmetic was recomputed here. For a forum post it means "the post says this", not "this is true". *Hypothesis* is an argument or inference that has not been established. *Open question* is unresolved.

Forum posts are cited by topic and post number (`#3338 post 122`).

---

## 1. Main findings

1. **The design named in issue #33 has been replaced by its authors.** On 2026-12-17 the #3338 authors published a successor, "Waystone" (Delving #3789, `S143`). It removes the mandatory Tripwire and the expected disabling, and SHRINCS backup branches become optional. *Verified fact* (`C280`, `C284`). This report covers both versions, because the withdrawn one raises the questions that step (d) has to answer.
2. **P-521 is not a durable fallback under the threat model.** It is a discrete-logarithm curve, so Shor's algorithm applies to it. If the unreviewed `L[1/2]` preprints hold and their constants fall, a larger curve would not be a durable classical fallback either. *Hypothesis, conditional* (`C288`, `C343`).
3. **After a mandatory Tripwire fires, a holder can spend only if they had prepared a post-quantum leaf and can still use it.** Otherwise the consensus rules make the coins unspendable, even for the rightful holder. No third party is needed to sign, but someone other than the holder decides when the ECC path ends. *Conditional* (`C285`).
4. **The Tripwire restates the open question of #24; it does not answer it.** Its on-chain trigger is objective, but its proponents do not expect it to fire. They expect a later soft fork, made when "the future ecosystem" judges the threat too severe. That is the subjective trigger #24 left open. *Verified fact* for the text (`C283`); the conclusion is this report's inference (`C287`).
5. **Whether disabling would be confiscation is disputed.** Unmigrated legacy coins are outside the scope of both versions, so `C180` and `C233` stay open (`C286`, `C287`).

---

## 2. State of the sources

| Source | State when read | Change since issue #33 recorded it (2026-12-10) |
|---|---|---|
| `S140` Delving #3338, design proposal | 235 posts, highest number 237, last post 2026-12-19T16:43:13Z | Was 154 posts. Opening post edited on 2026-12-08 and 2026-12-17 |
| `S141` Delving #3485, rationale for expected ECC disabling | 104 posts, highest number 108, last post 2026-12-18T18:28:41Z | Was 2 posts |
| `S142` Delving #3459, counter-proposal | 13 posts, last post 2026-12-10T16:47:34Z | Was 10 posts |
| `S143` Delving #3789, Waystone (successor to #3338) | 128 posts, highest number 132, last post 2026-12-21T07:10:37Z | Did not exist |
| `S144` Delving #3454, stateless SHRINCS size | 18 posts, last post 2026-12-19T17:56:43Z | — |
| `S145` Delving #3446, external benchmarks | 28 posts, last post 2026-12-17T17:22:15Z | **Not reproduced, not verified** |
| `S146` arXiv 2612.13694v1 | PDF read | — |
| `S147` ePrint 2026/3224 | Abstract page only; PDF inaccessible (`U33-1`) | — |
| `S148` Delving #3288, update of `S120`–`S121` | 23 posts (was 21) | Posts 22 and 23 are new |
| `S149` CHECKSIGMUX draft, cited by Waystone | Commit `81bcdb21` | — |

In three topics the highest post number exceeds the post count, so some numbers are not publicly visible. Post counts and votes are not evidence of agreement; `#3789 post 39` notes many recently created accounts.

---

## 3. Design options as stated by their authors

### 3.1 Option P — #3338 (2026-12-07, edited 2026-12-08; replaced 2026-12-17)

**Stated design** (*verified fact*, `C281`, `C283`):

- An output type that commits to a Merkle root of scripts, like P2MR, with two leaf versions.
- **PQC leaves:** SHRINCS, SHRINCS+P-521, or SHRINCS+P-521+secp256k1.
- **ECC leaves:** P-521, or P-521+secp256k1. They "may be disabled in a later soft fork if/when funds secured solely by P-521 are at imminent risk of being stolen".
- A **Tripwire** encodes that expectation: a transaction spending from a chosen P-521 NUMS point disables the ECC leaf version automatically (`#3338 post 186`).
- "Wallets must provide a SHRINCS spending path." This is a convention, not a consensus rule (`#3338 post 186`).
- No option for secp256k1 alone. The first version had no secp256k1 at all; the 2026-12-08 edit added the hybrids (`C282`).
- The authors take no group position on freezing existing outputs.

**Failure cases stated in the threads** (it is a *verified fact* that they are stated; the consequences are *hypotheses*):

| Case | Source |
|---|---|
| An output without a usable SHRINCS leaf becomes unspendable after disabling | `#3338 posts 1`, `122`, `134` |
| P-521+secp256k1 leaves are disabled too, even if secp256k1 is still sound. The answer calls this unlikely but does not rule it out | `#3338 post 186` |
| An adversary will not trigger the Tripwire; if it fires, that is "after disaster strikes" | `#3485 post 1`, `#3288 post 22` |
| `k/n ECC + 1/n PQ` multisig cannot be expressed with split leaf types | `#3338 posts 81`, `122` |
| A mnemonic alone may not regenerate the SHRINCS leaf, because the key depends on tree shape and pruning choices | `#3338 post 64` |
| A faulty backup path can stay unnoticed until ECC spending is disabled | `#3338 post 131` |
| A static SHRINCS leaf shared across addresses links ECC spends; stateful counters fingerprint signers | `#3338 post 203` |

**Assumptions the design needs:** P-521 stays sound for longer than secp256k1 (`#3338 post 48` notes that this is assumed); SHRINCS is sound and correctly implemented (`C16` is `unknown` here, and `#3338 post 116` describes the security proof as a draft); wallets follow the convention; nobody knows the discrete logarithm of the NUMS point.

### 3.2 Option E — #3485, the case for expected disabling

**Stated position** (*verified fact*): a new output type should carry a built-in expectation that broken cryptography will be removed, so that Bitcoin can rotate its cryptographic assumptions. The Tripwire only records that expectation; "its goal isn't even to be triggered". A later disabling soft fork would then be "not confiscatory, as the disabling was always expected" (`post 1`). An opt-in version is judged insufficient, because many wallets would not opt in (`posts 1`, `3`).

**Stated limits:** nothing can force a SHRINCS branch to exist, even with zero-knowledge proofs, since the key can be thrown away. An opt-in Tripwire is enough for holders who want protection for their own outputs (both `post 76`).

**Outcome:** "We have dropped expected disabling from our latest proposal" (`post 103`).

### 3.3 Option S — #3459, single-leaf counter-proposal

**Stated design** (*verified fact*, `C294`): P2MR with a single leaf type `0xC0`; a new SHRINCS check opcode; two decaf448 Schnorr opcodes; every existing tapscript rule kept, including secp256k1; no disabling. Wallets decide which signatures are safe.

**Failure cases:** the opening post states none. Points raised by this report:

- *Verified fact (pinned text):* in leaf `0xC0`, BIP 342 rejects initial stack elements over 520 bytes. A SHRINCS signature is at least 548 bytes (draft-stated). The new opcode would have to come from `OP_SUCCESSx`, or signatures would have to be chunked or carried elsewhere (`C241`, `C267`). The post does not say which.
- *Open question:* coins with exposed ECC keys stay open to theft after a break. This is the trade-off already recorded for Option D3 in the #24 report.
- *Verified fact (known result):* decaf448 is also a discrete-logarithm group, so the quantum objection in §5.1 applies to it.

### 3.4 Option W — Waystone, #3789 (current proposal of the #3338 authors)

**Stated design** (*verified fact*, `C284`, `C291`):

- P2MR with **one** leaf type and the BIP 342 opcodes. Each public key gets a prefix byte that selects its type, as in CHECKSIGMUX (`S149`).
- Key types: P-521 Schnorr (66-byte key, 131-byte signature); SHRINCS (48-byte key; 5,777 bytes stateless, 548 to 4,615 bytes stateful); P-521+SHRINCS; and each of these with secp256k1 added.
- **No Tripwire, no expected disabling, no required SHRINCS branch.** Opt-in disabling may be proposed separately.
- No option for secp256k1 alone, so that adoption reduces reliance on 256-bit curves.

**Costs the authors state:** the change favours P-521 adoption "at the expense of complicating a potential future migration to even stronger cryptography". Shorter signature formats were passed over to keep batch verification possible (`post 88`).

**Failure cases and objections in the thread:**

| Point | Source | Label |
|---|---|---|
| A holder can pair secp256k1 with a publicly known P-521 key, which restores secp256k1-only security at a higher fee | `posts 12`, `30`, `76` | Verified fact (follows from the stated design; `C293`) |
| The address does not show whether a SHRINCS branch exists | `posts 13`, `34` | Verified fact (only a Merkle root is committed) |
| Holders who want secp256k1 may stay on Taproot, with the key exposed and no fallback | `posts 37`, `83`, `116` | Hypothesis |
| Allowing secp256k1 alone would leave most users exposed, as key reuse does today | `posts 65`, `66` | Hypothesis |
| An address type that marks "safe" coins could make freezing the others easier | `post 114`; contested in `post 123` | Hypothesis, disputed |
| ECC leaves stay open to theft after an ECC break when the keys are known to others or reused | `#3338 post 236`, `#3789 post 120` | Conditional |

---

## 4. Comparison with #24 and the pinned BIP drafts

### 4.1 Mapping to the #24 options

| #24 option | Closest design here | Same | Different or in conflict |
|---|---|---|---|
| **A** shared `0xc0` leaf, narrow ECC disabling | — | — | No design read here proposes it |
| **B** "run then fail" | — | — | Not proposed. `#3338 post 81` suggests a related rule: a leaf with an ECC check must also contain a PQC check |
| **C** two leaf worlds | **P** | ECC leaf that can be disabled, unencumbered PQC leaf, scheme chosen per key | P names P-521 as the everyday curve. Limits (1) and (2) of `C263` carry over: no enforced PQC leaf, no mixed multisig |
| **D1** permissive `leaf Q` | — | — | Requested for mixed multisig (`#3338 post 81`), not adopted |
| **D2** opt-in tripwire | **W** leaves room for it | Per-key prefix byte, no mandatory disabling | W defines no opt-in mechanism. Suggestions: an opcode (`#3338 post 122`, `#3789 post 104`), a key-prefix bit (`#3789 post 119`) or a separate leaf type (`#3789 posts 1`, `121`) |
| **D3** no ECC disabling | **S**, and **W** as written | No consensus kill switch | S allows secp256k1 alone, W does not |

*Verified fact:* the authors moved from a form of #24 Option C to a design without mandatory disabling. That describes the proposals; it does not support any option.

### 4.2 Fit with BIP 360, BIP 342, BIP 363 and CHECKSIGMUX

| Topic | Pinned text | Design P | Design W | Design S |
|---|---|---|---|---|
| Output commitment | 32-byte Merkle root (`S01`, `S65`) | Compatible | Compatible; cites BIP 360 at commit `01b72c1d` | Compatible |
| Leaf version | `0xc0` runs BIP 342; other versions must succeed until defined (`C266`) | Needs two versions; numbers not stated in the opening post | **Gap:** one leaf type, number not stated. Prefixed keys conflict with BIP 342's 32-byte key rule if `0xc0` is reused. `#3789 posts 43` and `106` suggest keeping `0xc0` and using `0xc2` | Reuses `0xc0` |
| 520-byte element limit (`S101`) | Blocks raw SHRINCS signatures (`C241`, `C267`) | Not addressed in the opening post | Changed "only for certain opcodes"; no number given | Not addressed |
| secp256k1 alone | Allowed in a `0xc0` leaf (`S65`) | **Conflict:** excluded | **Conflict:** excluded | Allowed |
| Depth-zero trees | Succeed without execution in `S01`; executed in `S65` (`C205`) | Not addressed | The cited commit has the `S65` rule | Not addressed |
| SHRINCS sizes | 48-byte key, 548 bytes or more, 5,777 bytes (`S203`; `unknown`, `C16`) | Same | Same | Not stated |

- *Verified fact:* the BIP 360 file at Waystone's cited commit differs from `S65` only in one paragraph about witness size. `S204` changed the Python helper and its vectors, not the BIP text.
- *Verified fact (arithmetic):* CHECKSIGMUX allows stack elements up to 6,000 bytes. Waystone's largest hybrid signature is 131 + 5,777 + 64 = 5,972 bytes, or 5,973 with a sighash byte, so it would fit with 27 bytes to spare. Waystone does not say that it adopts that limit (`C291`). A 7,856-byte SLH-DSA-SHA2-128s signature would not fit.
- *Conditional (`C292`):* in Waystone's hybrid, the SHRINCS signature also covers the P-521 signature. The #24 report noted that this order can break same-message retry safety for **stateful** SHRINCS when the ECC signature is randomized (`C263`, conditional on `C18`). The Waystone opening post does not address it.
- BIP 360 and BIP 363 have both moved since they were pinned (`U33-4`). Those newer revisions were not analysed.

### 4.3 Size arithmetic

*Verified (arithmetic), recomputed here* (`C295`). One input, two P2MR outputs, depth-one tree, one-byte key prefix, default sighash. Signature sizes are the drafts' own figures.

| Spend | Signature | Weight | Virtual size | Relative to secp256k1 leaf |
|---|---:|---:|---:|---:|
| secp256k1 leaf (not offered by P or W) | 64 B | 686 WU | 171.5 vB | 1.00× |
| P-521 | 131 B | 787 WU | 196.75 vB | 1.15× |
| P-521+secp256k1 | 195 B | 884 WU | 221 vB | 1.29× |
| SHRINCS stateful, smallest | 548 B | 1,188 WU | 297 vB | 1.73× |
| SHRINCS stateless | 5,777 B | 6,417 WU | 1,604.25 vB | 9.35× |
| P-521+SHRINCS stateless | 5,908 B | 6,615 WU | 1,653.75 vB | 9.64× |

The first two rows match `#3789 post 83`. A holder forced from a P-521 leaf to a stateless SHRINCS leaf would pay about 8.2 times the fee at the same fee rate. The 1.29× row is also the price of the known-key workaround in §3.4.

---

## 5. P-521 option

### 5.1 Durability

| Statement | Label |
|---|---|
| Shor's algorithm solves discrete logarithms on P-521 as on secp256k1; a larger curve needs a larger machine, not a different one | Verified fact (known result; T2 in the threat model) |
| The #3338 authors treat P-521 as possibly temporary: it "may be subject to CRQCs or breakthroughs in classical cryptanalysis" | Verified fact (attribution) |
| P-521 has a larger margin than secp256k1 against generic attacks: about 2^260 operations (`#3338 post 186`), against about 2^128 | Verified fact for generic attacks only |
| If the `L[1/2]` classical algorithms hold (`S200`, `S201`) and their constants fall, P-521 would not be a durable classical fallback | Hypothesis, conditional (`C343`) |
| `S202` puts its own crossover with Pollard's rho far beyond P-521 | Verified fact (attribution, `C342`); the proof is not checked |
| P-521 resists the undisclosed attack that motivated #3338 better than secp256k1 does | **Open question.** The sources read give no description of that attack |
| How long P-521 would last | **Open question** (`C344`) |

The preprints carry their authors' own caveats (AI-generated text, no human understanding of the proof, impractical constants), as recorded in the [threat model](../docs/THREAT_MODEL.md). They do not show that P-521 is weak today. They do mean that "a bigger curve" should not be treated as a permanent answer.

### 5.2 Parameter origin

*Disputed* (`C290`). Proponents cite a recent reconstruction of the curve seeds and call intentional weakness "exceedingly unlikely" (`#3338 post 1`). `#3338 post 154` lists checks and reports no skipped candidate curves. Others answer that a plausible reconstruction does not establish how the parameters were made, and point to the unexplained base point (`#3338 post 149`, `#3789 posts 9`, `98`). `#3789 post 107` replies that the choice of generator does not affect security.

None of those checks was reproduced here, and the reconstruction itself is not pinned (`U33-5`). Who designed the curve is not used as an argument in either direction.

### 5.3 Implementation and node cost

All performance figures below are **unverified forum figures** (`C289`, `unknown`).

| Topic | What the threads say |
|---|---|
| Verification cost against secp256k1 | About 4× per vbyte in theory (`#3338 post 93`); 3.6× per byte, "very early numbers" (`post 98`); about 30× for naive code, perhaps 7× once optimized (`post 135`) |
| Worst-case block | From about 3 s to about 20 s if P-521 costs up to 10× per byte (`post 200`). A signature cache is proposed to bound it, but `post 201` says some discussed soft forks would break that mitigation |
| Nonces and key derivation | The order is 521 bits, 9 more than a SHA-512 output. Ports of BIP 340 and BIP 32 need a wider hash output to avoid biased nonces (`post 7`) |
| Hardware support | Support is often specific to an algorithm as well as a curve, so P-521 Schnorr may be hard to run on a hardware module (`post 113`) |
| Alternatives raised | P-384, a 384- or 512-bit Koblitz curve, Ed448 or decaf448, or no new curve (`posts 37`, `93`, `110`, `115`, `135`; #3459) |

*Open question:* worst-case P-521 validation time on ordinary hardware. ADR 0002 makes full-node cost a criterion, and no measurement reproduced by this project exists.

### 5.4 Self-custody

- *Verified fact (attribution):* P-521 allows BIP 32-style public derivation, so watch-only wallets and multisig xpubs remain possible. SHRINCS has no equivalent (`#3338 post 81`, `#3288 post 22`; `C12`). This is the main practical argument for it.
- *Hypothesis:* P-521 needs new signing code, and bugs there would expose holders who gain nothing if secp256k1 turns out to be sound. The P-521+secp256k1 hybrid limits that risk, for about 12% more virtual size than P-521 alone.

---

## 6. Tripwire

This section concerns Option P. Waystone has no Tripwire, but opt-in variants are still being proposed.

### 6.1 What it does

| Statement | Label |
|---|---|
| Trigger: a transaction spending from a chosen P-521 NUMS point is included on chain (`#3338 post 186`) | Verified fact |
| Effect: the ECC leaf version of the new output type is disabled automatically, for everyone | Verified fact |
| It "is not a security mechanism as it can only be triggered by a benign ECDLP breaker" (`#3338 post 1`) | Verified fact |
| "It isn't expected to trigger; the disabling should be done by the future ecosystem when they judge the threat to be too severe" (`#3338 post 3`) | Verified fact |
| It covers only the new output type, not legacy outputs | Verified fact |
| It motivates wallets to include SHRINCS branches | Hypothesis. `#3338 post 227` argues that it could instead discourage migration |
| Delay between trigger and effect, needed for reorganizations | Open question; 100 blocks is given as an example in `#3338 post 122` |

### 6.2 Can the holder always spend alone, without a third party?

*Conditional analysis of the stated rules* (`C285`). "Usable" means that the holder has the SHRINCS key material, knows the script tree, has working software and can pay the fee.

| Holder's situation | Before disabling | After disabling (Tripwire or later soft fork) |
|---|---|---|
| ECC leaf and a usable SHRINCS leaf | Can spend alone | Can spend alone, at about 8 times the fee for a stateless signature |
| ECC leaf only (the wallet omitted SHRINCS) | Can spend alone | **Cannot spend.** Permanent under the stated rules |
| SHRINCS leaf present, but key lost or tree data not recoverable from the backup | Can spend alone | **Cannot spend.** `#3338 post 134`: a 1-of-2 choice becomes 1-of-1 |
| P-521+secp256k1 as the only leaf, secp256k1 still sound | Can spend alone | **Cannot spend**, although the coins may not have been at risk |
| Output too small to pay for a SHRINCS spend | Can spend alone | Spendable in principle, uneconomic in practice |
| Offline for years, unaware of the event | Can spend alone on return | Depends on having a usable SHRINCS leaf |
| Legacy output, never migrated | Unaffected | Unaffected, and still exposed to theft if secp256k1 breaks |

No co-signer, custodian or allowlist is involved in any row. What changes is that the validity of an existing path depends on an event the holder does not control.

### 6.3 Is a subjective step or a small group needed?

- **The Tripwire itself needs no vote.** Any node can check the trigger. But whoever can compute that discrete logarithm decides whether and when to publish it, and miners decide whether to include it. `#3338 post 233` asks what would stop a quantum-capable miner from suppressing it.
- *Hypothesis:* if someone knew the discrete logarithm of the chosen point, they could disable the leaf at will. The construction would have to be publicly verifiable. The threads read here give no final specification.
- **The expected route does need a judgement.** The later soft fork requires agreement that the threat is severe enough. `#3485 posts 14` and `89` argue that "broken" is not a yes-or-no property, since the cost of an attack matters. `#3485 post 67` expects such a fork to be contentious.
- *Hypothesis:* that coordination step is a possible control point under ADR 0002. A mandatory Tripwire does not remove it.

### 6.4 The confiscation objection

*Disputed* (`C286`). Both positions are listed without resolving them.

| Position | Argument | Source |
|---|---|---|
| **It is, or may be, confiscation** | The choice belongs to the user, not to the protocol; "too close to confiscation" (said of disabling secp256k1) | `#3338 post 20` |
| | "No consensus rule should invalidate a spend that was valid when its output was created" | `#3338 post 102` |
| | A condition triggered later by someone other than the holder is "a transfer of control" | `#3338 post 115` |
| | "Not everyone is rational and not all software is bug-free, so disabling a spending path will almost certainly be confiscatory" | `#3485 post 100` |
| | It does not save an ECC-only output, it freezes it: "a total loss for the user" | `#3338 post 122` |
| | Small coins may stay uneconomic to attack after a costly break, yet would be disabled | `#3338 posts 37`, `97`, `117` |
| **It is not confiscation** | The output encoded the condition from the start, and using the new type is voluntary | `#3338 post 109`, `#3485 post 99` |
| | Holders were told to keep a SHRINCS branch, so the disabling "was always expected" | `#3485 post 1` |
| | Without prior notice, a sudden break could lead to a worse split in which coins are burned | `#3485 post 76` |
| | Reliance on weak keys by many holders affects confidence in everyone's coins | `#3485 posts 1`, `80` |
| **Alternatives that keep the choice with the holder** | Opt-in opcode, key prefix or leaf type. An unenforced prefix bit set today is itself called confiscatory if it is acted on later (`#3789 post 121`) | `#3338 post 122`, `#3789 posts 104`, `119`, `121` |
| | A committed acknowledgement of the risk in place of a Tripwire | `#3485 posts 78`, `85` |
| | A trigger output chosen by the holder ("scram") | `#3485 post 100` |
| | Wallet standards, audits and recovery tests | `#3338 posts 131`, `155` |

Two observations from this report:

1. *Hypothesis:* notice at creation is the strongest argument against the word "confiscation", and it holds best for a holder who knowingly built the output. It is weaker for a holder whose wallet chose the output type, omitted the branch or failed to back it up. Consensus cannot tell these cases apart, because the output shows only a Merkle root (`C263`).
2. *Verified fact:* the argument covers only outputs created after activation. The authors say that disabling in the new type is unrelated to existing outputs (`#3338 post 1`), so it gives no basis for freezing those.

### 6.5 Unmigrated, misconfigured and long-term cold storage coins

| Coins | Option P | Option W | Status |
|---|---|---|---|
| Legacy, not migrated | Not addressed | Not addressed; `#3789 post 113` does not expect agreement on outlawing sends to old addresses | **Open question** (`C180`, `C233`) |
| Migrated, no usable SHRINCS leaf | Frozen if ECC leaves are disabled | Spendable, but open to theft if P-521 breaks | **Open question:** which harm is worse is a value judgement |
| Long-term cold storage in the new type | Needs a SHRINCS backup that works decades later, possibly never exercised | The same if the holder wants post-quantum protection, but not required | **Open question:** no recovery standard was found in the sources read |

### 6.6 Does the Tripwire change the open question of #24?

**It reformulates it.** The question recorded in `C265` is whether a subjective ECC-disabling trigger is acceptable in a new output type.

| Part of the question | Effect of #3338 and #3485 | Status |
|---|---|---|
| Can the trigger be objective? | Yes in form, as `S120` already described. Its proponents do not expect it to fire | Unchanged |
| Who decides in practice? | A later soft fork | Unchanged, still subjective |
| Is notice at creation enough to count as consent? | Argued in more depth by both sides | **Sharpened**, still open |
| Can consensus ensure that a usable PQC leaf exists? | No (`#3485 post 76`), consistent with `C263`. `#3338 post 171` proposes a mandatory slot, "a slot and not a proof" | Unchanged |
| Legacy coins | Explicitly out of scope | Unchanged |
| Must every new output be subject to disabling? | The authors withdrew this on 2026-12-17 after objections | **Changed:** the current proposal has no mandatory disabling |

For step (d), a more useful question may be: *can a holder opt in to disabling, with a verified recovery path, without imposing it on anyone else?* This is a suggested framing, not a selected policy.

---

## 7. ADR 0002 criteria

Qualitative entries. All are *hypotheses* unless marked otherwise. Nothing was measured.

| Criterion | P (#3338, replaced) | W (Waystone) | S (#3459) |
|---|---|---|---|
| **Self-custody** | Lost after disabling for holders without a usable SHRINCS leaf (`C285`) | No consensus-imposed loss; theft risk after an ECC break | As W; secp256k1 alone also allowed |
| **Censorship resistance** | ECC and PQC leaf versions are visible when spending and could be filtered. Miners could withhold the trigger | Key prefixes are visible when spending and could be filtered | Opcodes are visible when spending and could be filtered |
| **Fungibility** | Leaf type visible when spending; a static SHRINCS leaf links spends (`#3338 post 203`) | Key type visible when spending (`#3789 post 115`); the address type is meant to mark coins as not relying on secp256k1 alone | Key type visible when spending; the output reveals no curve choice |
| **No control point or allowlist** | No allowlist. The trigger and the later soft fork are possible control points | None defined; opt-in variants would need review | None defined |
| **Node cost on ordinary hardware** | P-521 and SHRINCS verification costs unknown here (`C289`, `C16`) | Same | decaf448 and SHRINCS costs unknown here |
| **Unmigrated coins without consent** | *Open question*, out of scope | *Open question*, out of scope | *Open question*, not mentioned |

---

## 8. Arguments excluded or limited under ADR 0002

These appear in the sources. They are recorded so that readers can see they were **not** used.

| Argument in the source | Where | Treatment |
|---|---|---|
| The design is "consistent with the US government advisories" | `#3338 post 1` | **Excluded.** Government advice is not evidence |
| It is consistent with "the actions of Google, Microsoft and OpenSSH" | `#3338 post 1` | **Excluded.** Vendor behaviour is not evidence |
| P-384 is acceptable because a government advisory cites it | `#3338 post 93` | **Excluded** |
| Large companies are leaving P-256, so secp256k1 is at risk | `#3789 posts 41`, `53`, `54`, `58` | **Excluded** as evidence about secp256k1 |
| Government statements suggest that an attack is within reach of a nation state | `#3789 post 47` | **Excluded.** The post gives no method and says the cost is not known |
| Governments have not hurried, so the urgency is doubtful | `#3789 post 39` | **Excluded.** The same rule applies in the other direction |
| P-521 is good because it is standardized | `#3338 post 1`, `#3789 post 1` | **Excluded** as a security argument. Availability of implementations is a separate, checkable point |
| P-521 is bad because of who designed it, or because Bitcoin's creator did not choose it | `#3459 post 8`, `#3789 posts 9`, `50` | **Excluded** as proof. Unexplained parameters are a legitimate question (§5.2) |
| Well-known developers or many participants support or oppose it | Several threads | **Excluded** |
| SHRINCS signing and verification match FIPS 205 algorithms | `#3338 post 1` | **Limited.** Useful for comparing implementations; not a proof of security |

What remains after exclusion: generic-attack margins, Shor's algorithm, sizes, structural facts about Merkle commitments, stated failure cases, and unverified measurements. **None of it settles which design is preferable.**

---

## 9. Secondary sources

### 9.1 #3454 — smaller stateless SHRINCS signatures (`S144`, `C296`, `unknown`)

- *Verified fact (attribution):* a "mixed layers" variant is reported at **5,131 bytes** against 5,777 bytes in the draft (11.2% smaller), with 1,571 against 2,792 worst-case verification compressions, for the same budget of 2^40 signatures.
- *Verified fact (attribution):* the variant departs from the FIPS 205 algorithm, and the opening post says that its complete security analysis is still outstanding. `Post 8` says the SHRINCS working group set aside newer few-time schemes because they lack robust security proofs.
- Smaller figures in the thread (3,300 to 4,001 bytes) rely on lower signature budgets or unproven constructions, so they are not comparable with 5,131 bytes.
- **Not reproduced here.** At 5,131 bytes the signature would still exceed the 520-byte limit, and the questions in §6 would not change.

### 9.2 #3446 — external benchmarks (`S145`, `C297`)

> **NOT REPRODUCED / NOT VERIFIED.** No code from this thread was downloaded, built or run by this project. The figures must not be used as evidence for a design choice.

- The opening tables model BIP 360 **v0.12.1**, not `S65`. For SLH-DSA-SHA2-128s they give 7,932 witness bytes, 2,120 vB, 471 transactions per block and 1.212 ms per verification. For ML-DSA-65 they give 683 transactions per block.
- Later posts give 623 transactions per block for stateless SHRINCS, and 130.34 µs (SHA-NI) or 453.40 µs (portable) per verification.
- *Verified (arithmetic) only:* two **size** figures agree with arithmetic done here. 623 per block follows from the 6,417 WU in §4.3. 2,120 vB equals this project's `C380` size plus one output and one 32-byte tree level (8,274 + 172 + 32 = 8,478 WU, or 2,119.5 vB). This says nothing about the timings.
- One table in the thread lists a 32-byte SHRINCS key, while the draft uses 48 bytes.

### 9.3 arXiv 2612.13694v1 — attack latency at spend time (`S146`, `C298`)

- *Verified fact (attribution):* the paper **estimates** that at most 13 quantum-networked or 37 classically networked machines could recover a secp256k1 key in about 21 seconds after the key is revealed. It models the chance of finishing before the next Bitcoin block as rising from about 61% to about 96%.
- *Verified (arithmetic):* the probabilities follow from exp(−t/600 s): 0.615 for 292 s, 0.966 for 21 s and 0.030 for 2,100 s.
- **This is a theoretical estimate, not a hardware demonstration.** It assumes fault-tolerant machines with 1,457 logical qubits each, 15 µs per Toffoli gate and a whole fleet kept primed. The paper calls quantum networking "an unresolved technological challenge". It reports no such machine.
- *Conditional relevance:* hiding a public key until spending (P2MR, and the exposure classes of BIP 362, `S66`) would not protect an ECC spend against such an attacker. That bears on every ECC leaf in P, W and S, and on arguments for keeping keys hidden (`#3789 posts 37`, `59`). A SHRINCS-only leaf exposes no discrete-logarithm key.
- The paper gives no figure for P-521. No extrapolation is made here.

### 9.4 ePrint 2026/3224 — lower bound for hash-based signatures (`S147`, `C299`)

- *Verified fact (attribution, abstract only):* the paper claims a bound of Ω(λ²/log λ) on signature length for "a very wide class of one-time signatures" in the random oracle model, and a lower bound for one-time threshold schemes.
- **Proofs not verified, PDF not read** (`U33-1`).
- *Hypothesis:* if correct, one-time hash-based signatures in that class have little room for asymptotic improvement. The abstract states no constant, so it gives **no byte figure** for SHRINCS. It concerns one-time signatures, so it neither confirms nor contradicts the many-time variant in §9.1.

---

## 10. Limits

1. This is a reading of texts plus size and probability arithmetic. No external code, proof or benchmark was run or checked.
2. The threads are live. Posts can be edited or deleted, and #3789 was active on the day it was read. Immutable copies exist only for some pages (`U33-2`).
3. Waystone is a high-level description. The thread as read contains no BIP text, leaf version number or complete resource limits.
4. Some linked material was not read: the original Tripwire mailing-list post, other proposals (Hashcover, Hashstone, Stonehedge) and the curve-origin report (`U33-3`, `U33-5`).
5. The report was written by an AI agent. Review by another AI model is not independent human expert review.

## 11. Open questions for step (d) (#39)

1. Can opt-in disabling be bound to a verified recovery path, so that a holder cannot freeze their own coins by mistake?
2. Does notice at creation count as consent when a wallet, not the holder, chose the output type?
3. What must a backup contain to rebuild a SHRINCS leaf decades later, and how is that tested?
4. What is the worst-case validation time of P-521 and SHRINCS on ordinary hardware?
5. Can a hybrid keep stateful retry safety when SHRINCS signs over a randomized ECC signature?
6. What happens to coins that never migrate? None of the designs read here answers this.

**Explicit statement:** this report selects no design, no disabling policy and no cryptographic primitive. It makes no security claim. Independent human expert review (G2 and G5) remains required before any security claim or upstream step.
