# Non-confiscation migration: approaches, candidate plans and synthetic scenarios

**Tracking:** [issue #39](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/39), step (d) of [docs/ROADMAP.md](../docs/ROADMAP.md). **Provides scenarios to:** [issue #11](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/11) (R11).
**Evidence registers:** [CLAIMS.md](CLAIMS.md#non-confiscation-migration-39) (new rows `C400`–`C419`) · [SOURCES.md](SOURCES.md#non-confiscation-migration-39) (existing pins only).
**Builds on:** [DELVING-3338-design-analysis.md](DELVING-3338-design-analysis.md) (#33), [WATCH-2026-12-07-leaf-types.md](WATCH-2026-12-07-leaf-types.md) (#24), [R38 benchmarks](../benchmarks/R38-prototype-benchmarks.md) (#38), [THREAT_MODEL.md](../docs/THREAT_MODEL.md), [migration/README.md](../migration/README.md), [ADR 0002](../docs/decisions/0002-verification-first.md).
**Sources read:** 2026-12-21 UTC.

> **Non-selection notice.** This report selects no migration policy, output design, disabling rule or cryptographic primitive, and it makes no security claim. The plans in §5 are candidates for discussion, not recommendations. Nothing was simulated: §6 specifies scenarios that R11 can run later. Independent human expert review ([gates G2 and G5](../security/README.md)) remains required.

**Labels.** **VF** = *verified fact*: the pinned text says it, or the arithmetic was recomputed here. For a forum post, VF means "the post says this", not "this is true". **H** = *hypothesis*: an argument or inference that has not been established. **OQ** = *open question*.

Forum posts are cited by source and post number (`S141 #100`). `S140` is Delving #3338, `S141` is #3485, `S142` is #3459, `S143` is #3789 (Waystone), `S148` is #3288.

---

## 1. Main findings

1. **No approach in the pinned sources avoids both kinds of loss.** Take a coin whose elliptic-curve (ECC) key is exposed and which has no usable post-quantum path. If ECC spending stays valid after a break, the coin can be stolen. If ECC spending is disabled, the coin is frozen for its owner as well. *Hypothesis, structural inference* (`C406`).
2. **The disagreement is about who decides, and when.** The approaches differ mainly in whether the condition that ends a spending path is set by the holder, known when the output is created, or added later (§4). *Hypothesis* (`C405`, `C418`).
3. **Plans without confiscation are possible, but they accept theft risk.** Section 5 gives three candidates. In each one, no consensus rule makes a coin unspendable unless its holder opted in. None of them protects exposed coins that never move. *Conditional* (`C408`, `C419`).
4. **Opt-in disabling can be tied to a proof of recovery, but only at one point in time.** A rule could require a valid post-quantum signature before the ECC path closes. That shows the key worked on that day. It cannot show that the holder will still have it later. *Hypothesis* (`C409`).
5. **Adding a rescue path does not protect legacy coins by itself.** As long as the old signature stays valid, an attacker can use it. A rescue path protects only when the old path is also restricted, and that restriction is the disputed step. *Conditional* (`C410`).
6. **Moving coins is cheap in block space; falling back to post-quantum signatures is not.** Migrating one P2WPKH coin takes 486 WU. Spending the migrated coin later with a stateless hash-based signature takes 6,245 WU (SHRINCS, declared size, not reproduced) or 8,306 WU (SLH-DSA-128s, prototype size). *Verified arithmetic* (`C412`).

---

## 2. Inventory of approaches

| ID | Approach | What it does | Pinned source |
|---|---|---|---|
| **A1** | Voluntary migration only | A stronger output type is offered. ECC is never disabled. Holders decide when to move | `S120` posts 3, 16, 18, 20 (`C264`); `S143` #1 as written (`C284`) |
| **A2** | Expectation of disabling (Tripwire) | ECC leaves of a **new** output type are expected to be disabled, and an on-chain trigger records that expectation. Withdrawn by its authors on 2026-12-17 | `S140` #1, #3, #186; `S141` #1; withdrawal in `S141` #103, `S143` #1 (`C280`–`C284`) |
| **A3** | Opt-in disabling | The holder chooses, per output or per key, whether an ECC path can be closed | Six variants in §2.1 |
| **A4a** | Consensus restriction with a fixed date | Old signatures are restricted at a height announced in advance | `S02` (BIP 361 draft), `S41` lines 43–91 and 172–187 (`C400`, `C401`) |
| **A4b** | Consensus restriction without a date | A later rule disables ECC when a condition or a judgement is met | `S140` #3, `S141` #1, `S148` #7, #8 (`C402`) |
| **A5** | Minimal counter-proposal #3459 | One leaf type, new opcodes, all existing rules kept, no disabling. "People (wallets) decide which types of sigs are safe to use" | `S142` #1 (`C294`) |

A5 is a concrete form of A1. It is listed separately because issue #39 asks for it, and because it keeps secp256k1 alone available while Waystone does not.

### 2.1 Opt-in variants (A3)

*Verified facts* (attribution, `C403`). None of these is specified as a BIP in the sources read.

| Variant | Who closes the path | Source |
|---|---|---|
| Aliased ECC opcodes, or a key prefix, subject to a tripwire | The shared trigger, for holders who chose it | `S120` post 9, `S121` post 21 |
| `OP_TRIPWIRE_<curve>` inside a leaf | The shared trigger, for that leaf | `S140` #122; supported in `S143` #104, #120 |
| Separate leaf type that opts in | The shared trigger, for that leaf type | `S143` #1, #121 |
| One bit in the key prefix meaning "this key may be disabled by a future soft fork" | A later soft fork | `S143` #119; rejected in `S143` #121 |
| "SCRAM": the output names a coin, and spending rules change once that coin is referenced | Whoever controls the named coin, possibly the holder | `S141` #100 |
| Expiry height for the ECC leaf, chosen by the user | The holder, at creation | `S140` #219 |

### 2.2 Date and trigger variants (A4)

- **BIP 361 draft (A4a), VF.** Phase A forbids sending to quantum-vulnerable addresses, 160,000 blocks (about 3 years) after activation. Phase B restricts ECDSA and Schnorr spends 2 years later through a "quantum-safe rescue protocol" that the draft does not specify (`S02` lines 22–26, 80–96). The draft says that coverage "remains to be seen" and that no rescue is currently believed possible for P2PK (lines 138, 179).
- **Destruction after a deadline (A4a), VF.** `S41` reports arguments for destroying vulnerable coins after an upgrade period, and a separate draft BIP for a forced migration (lines 43–91, 172–187).
- **Routes without a date (A4b), VF.** `S148` #8 lists three: a tripwire, a miner lockdown and a new consensus rule. It says they give the trigger to "any cooperative CRQC", to "the majority hashrate" and to the "economic majority" respectively.
- **Closure with a permanent claim path (A4a), VF.** `S140` #91 suggests a published height, then a freeze, then claims at any later date with proof of an independent secret.

### 2.3 Related ideas, not analysed as separate approaches

Throttled spending ("Hourglass", `S02` lines 120, 179), collateral with hidden proofs and auctions (`S07` lines 242–262, `C83`), a recovery framework with "essential" and "accidental" secrets (`S07` lines 264–281, `C35`), and commit–reveal spending (`S41` lines 93–157). They act on legacy outputs and need a consensus restriction to be useful, so they meet the same objection as A4.

---

## 3. Effects matrix

A1 and A5 are grouped unless they differ. The baseline for every row is the current rule set, in which any valid signature spends.

### 3.1 Holder, unmigrated coins, coercion

| Approach | Holder can spend alone | Unmigrated coins, lost keys, long-term cold storage | Coercion and censorship |
|---|---|---|---|
| **A1 / A5** voluntary | **VF:** no rule removes a valid path. **H:** after an ECC break, an exposed key no longer gives exclusive control (`S141` #99) | **VF:** they stay spendable under current rules. **H:** exposed ones can be taken by whoever breaks ECC first (`S02` lines 116–118) | **H:** no new trigger to seize or pressure. A hashrate majority could still censor old coins (`S41` lines 78–82) |
| **A2** Tripwire | Conditional (`C285`): after disabling, only with a usable post-quantum leaf. A 1-of-2 becomes 1-of-1 (`S140` #134) | **VF:** legacy coins are out of scope (`C286`, `C287`). **H:** migrated coins with a missing or broken fallback are frozen | **H:** called "soft coercion" in `S140` #227. A miner could suppress the trigger (`S140` #233) |
| **A3** opt-in | **H:** unchanged for holders who do not opt in. Those who do carry the A2 risk by choice | **VF:** legacy coins are unaffected. **H:** a wrong or default opt-in can freeze the holder's own coins | **H:** depends on the trigger. Holder-owned: no shared pressure point. Shared: same as A2 for those who opted in |
| **A4a** fixed date | **VF:** after Phase B, only through the rescue protocol (`S02` line 26). **H:** a wallet that is not upgraded cannot pay a legacy address after Phase A | **VF:** no known rescue for P2PK (`S02` line 179). **OQ:** timelocks that outlast the date (`S41` lines 87–91) | **H:** a date gives time to prepare, and also a known target for lobbying to advance, delay or exempt |
| **A4b** no date | Same end state as A2 or A4a. **H:** less warning | Same as A2 (new outputs) or A4a (legacy) | **VF:** the trigger goes to a CRQC owner, the majority hashrate or the "economic majority" (`S148` #8). **H:** each is a pressure point |

### 3.2 Fungibility, node cost, capture

| Approach | Fungibility | Full-node cost | Legal or governance capture |
|---|---|---|---|
| **A1 / A5** voluntary | **H:** output types show who moved. A list of exposed coins "invites debates about freezing them" (`S143` #114); the opposite view is that visible migration makes a freeze less attractive (`S143` #123) | **VF:** no disabling logic. Larger signatures are the cost (`C380`, `C385`). **OQ:** ordinary hardware (`C332`) | **H:** lowest surface, since there is no date or trigger. Pressure moves to wallets and custodians |
| **A2** Tripwire | **VF:** leaf type is visible when spending. A static fallback leaf links ECC spends (`S140` #203) | **H:** one global flag plus reorganization handling. After it fires, spends become larger | **H:** the expected later soft fork needs a judgement, likely contentious (`S141` #67) |
| **A3** opt-in | **H:** the opt-in is visible at spend time and splits users into groups. A SCRAM coin links all outputs that name it (`S141` #100) | **H:** SCRAM adds UTXO lookups and state; `S141` #100 discusses the worst case. **OQ:** not measured | **H:** small for holder-owned triggers. A default set by large wallets would recreate a shared decision |
| **A4a** fixed date | **VF:** different rules for old and new outputs after set heights (`C05`) | **OQ:** the cost of rescue proofs is not specified in `S02` | **H:** highest legacy exposure: any exemption or claim rule needs an authority or a precise public test |
| **A4b** no date | Same as A2 or A4a | Same as A2 or A4a | **H:** deciding that a scheme is "broken" is not a yes-or-no question (`S141` #14, #89) |

Four points apply to every row:

- **VF:** consensus cannot check that a post-quantum fallback exists or works. A P2MR output shows only a Merkle root (`C263`, `S141` #76).
- **VF (attribution):** P-521 is also an elliptic curve. A migration to P-521 alone is not a post-quantum migration (`S143` #113, `C288`).
- **H:** compact stateful signatures suit managed signing hardware. A wallet restored from a mnemonic may have to use the stateless size, which one post calls a penalty on self-custody (`S140` #113, `C416`).
- **OQ:** no pinned source measures fungibility, censorship or capture effects. These cells are reasoning, not data.

---

## 4. The confiscation objection

*Disputed* (`C418`). This report records both sides and does not settle the question. Section 6.4 of the [#33 report](DELVING-3338-design-analysis.md#64-the-confiscation-objection) covers new outputs in more detail.

### 4.1 Arguments that a restriction is confiscation, or close to it

| Argument | Source |
|---|---|
| "No consensus rule should invalidate a spend that was valid when its output was created" | `S140` #102 |
| A condition "triggered later by someone other than the holder" is "a transfer of control" | `S140` #115 |
| "Not everyone is rational and not all software is bug-free, so disabling a spending path will almost certainly be confiscatory" | `S141` #100 |
| An ECC-only output is frozen, not saved: "still a total loss for the user" | `S140` #122 |
| Chances of recovery are better with a weakened scheme than with a disabled one | `S120` post 16 |
| Whether an attack pays depends on its cost and on the coin's value, so small coins may stay safe | `S140` #97, #117; `S141` #89 |
| A deadline can strike coins locked beyond it | `S41` lines 87–91 |

### 4.2 Arguments that it is not, or that the restriction is justified

| Argument | Source |
|---|---|
| The output encoded the condition, and using the new type is voluntary | `S140` #109, `S141` #99 |
| Holders were told to keep a backup, so disabling "was always expected" | `S141` #1 |
| If rescue covers most of the supply, a restriction is "at most mildly confiscatory" | `S02` line 138 |
| Allowing theft rewards "those who reach quantum capability earliest" | `S02` line 118 |
| Stolen coins may be spent quickly, lowering others' purchasing power and miner income | `S41` lines 56–63 |
| A date can be announced exactly, while the date of the first theft cannot | `S41` lines 70–76 |
| A sudden break without an agreed rule could cause a worse split, or theft with no response | `S141` #76, #77 |
| Holders may prepare only if everyone does, so an opt-in rule leaves shared risk in place | `S141` #1, #80 |

One argument in this group is limited by its own authors. The #3338 authors say that disabling in the new type has no bearing on legacy outputs, and one post by a proponent says that a fork disabling secp256k1 would give up Bitcoin's "primary value proposition" (`S141` #9). *Verified fact* (attribution).

### 4.3 Where consent differs

This is the report's own breakdown (*hypothesis*). It separates cases that the word "confiscation" often mixes.

| Case | When the condition is known | Who triggers it | Strength of the consent argument |
|---|---|---|---|
| Rule added later to existing outputs (A4a, A4b on legacy) | After creation | Others | None at creation. Rests on notice and time to move |
| Global rule on a new output type (A2) | At creation | Others | Notice exists. Weak if a wallet chose the type or omitted the fallback |
| Opt-in with a shared trigger (A3) | At creation, by choice | Others | Stronger. Still weak if opt-in is a silent default |
| Opt-in with a holder-owned trigger (A3: SCRAM, expiry height) | At creation, by choice | The holder | Strongest. Mistakes remain possible |

### 4.4 Theft is also a loss without consent

A plan with no freeze can still end with coins taken by an attacker. Supporters of restrictions make this point, and it is correct as far as it goes: "no coin becomes unspendable" is a statement about **rules**, not about outcomes. Which harm is worse is a value judgement that no source here resolves (*open question*, `C180`, `C233`).

### 4.5 Arguments not used

ADR 0002 excludes appeals to authority. `S02` cites a consultancy timeline, a standards body and historical quotations (lines 38, 76, 165). Forum posts cite governments and large companies in both directions. None is used here as evidence for or against a policy.

---

## 5. Candidate plans without confiscation

### 5.1 Definition used here

A plan counts as **non-confiscating** in this report if it passes all five tests. This is a working definition, not a community standard (`C407`).

| Test | Requirement |
|---|---|
| **N1** Validity | A spend that is valid under the rules in force when its output was created stays valid, unless the holder of that output opted in to a condition |
| **N2** Defined meaning | The effect of an opt-in is fixed in consensus **before** anyone can use it. A flag "for a future soft fork" fails this test (`S143` #121, `C404`) |
| **N3** No gatekeeper | No allowlist, identity check, certifier or third-party signature is needed to spend, migrate or opt in |
| **N4** Informed choice | Opt-in is off by default, separate from choosing the output type, and allowed only after a successful recovery test. Consensus cannot enforce this |
| **N5** No indirect freeze | The plan asks for no relay, mining or service policy that refuses spends of unmigrated coins |

*Limit of N1:* every soft fork makes some spends invalid. BIP 16 is raised as a precedent in `S141` #102. N1 is meant for outputs that give a holder exclusive control. An undefined witness version, which anyone can spend, is outside it.

### 5.2 Shared assumptions

- **S1.** A new output type exists that supports a post-quantum path and does not reveal its keys at rest. Its design is out of scope. A2 and A5 style outputs, Waystone and the regtest prototype could all serve as a placeholder.
- **S2.** The post-quantum path can be used from a backup alone, without signing state. No recovery standard was found in the sources read.
- **S3.** The signature scheme is sound. This is unproven here (`C16` is `unknown`; G2 is open).
- **S4.** Block weight stays at 4,000,000 WU, with no new witness discount.
- **S5.** No date is assumed for a quantum or classical break.

### 5.3 Plan P1 — voluntary migration with verified defaults

No disabling rule of any kind. Progress depends on wallets and fees.

| Stage | Action | Exit condition (no calendar date) |
|---|---|---|
| 0 | Publish a recovery standard and conformance tests: derivation, tree shape, script tree, backup contents (`S140` #64, #131) | Two independent wallets restore each other's test backups on regtest |
| 1 | Make the new output type available | Gates G1–G5 passed |
| 2 | **Fallback checked at creation.** Before showing an address, the wallet rebuilds the post-quantum key and the full tree from the backup material alone, then makes and checks a signature off-chain (`S140` #64) | The address is shown only if the check passes |
| 3 | **Migrate on spend.** New receive and change addresses use the new type by default. The holder can decline | No extra transaction: a new-type output adds 48 WU compared with P2WPKH and 0 compared with P2TR |
| 4 | **Holder-approved consolidation** when fees are low | The wallet shows the fee and warns that joining inputs links them |
| 5 | **Recovery drill.** One small post-quantum spend after setup or restore (`S140` #64) | About 1,562 to 2,077 vB per drill (§6.4) |
| 6 | Legacy outputs stay valid with no end date | — |

**Passes:** N1, N3 and N5 by construction; N2 and N4 do not apply, as there is no opt-in.
**Trade-off:** simplest, with no new trigger. It accepts that exposed coins that never move can be stolen.

### 5.4 Plan P2 — P1 plus opt-in disabling tied to a recovery proof

This addresses holders who want the ECC path closed, for example because addresses were reused or keys were shared (`S140` #236, `S143` #120).

- The holder marks an output or key as closable. The meaning is fixed at activation (N2).
- The trigger belongs to the holder: a height chosen in advance (`S140` #219) or a coin they control (`S141` #100). A shared tripwire (`S140` #122) could be offered as a separate choice.
- Closing the ECC path has three possible levels of proof (*hypothesis*, `C409`):

| Level | Condition for closing | What it shows | What it does not show |
|---|---|---|---|
| **L0** declared | A flag | Intent only (`S143` #119) | That any fallback exists |
| **L1** wallet-checked | The off-chain test of P1 stage 2 passed | That this wallet could sign on that day | Nothing visible to consensus or to others |
| **L2** proven on chain | The closing transaction carries a valid post-quantum signature from the key committed in the output | That the key worked when the path closed. A holder without the key **cannot** close the path by mistake | That the key will still exist later, or that a multisig or timelocked leaf can be satisfied in full |

L2 is this report's own suggestion. It is not a specification, it is not taken from a source, and it has not been reviewed. It costs at least one post-quantum signature and reveals the key, which links the holder's outputs. It also needs consensus state, whose worst case is unknown.

**Main objection:** `S141` #102 asks why a holder would not simply move the coins to an output without an ECC path. The same post sees more sense in it if everyone tries to move at once. For one coin, moving is simpler. Closing could help only when one signature covers many outputs, or when the ECC key is already exposed and moving would be a race. *Open question:* whether that benefit justifies new consensus rules.

**Passes:** N1 and N3 if specified as above. N2 needs a specification. N4 depends on wallets.
**Trade-off:** more protection for those who opt in, more complexity for everyone, and a new way to freeze one's own coins.

### 5.5 Plan P3 — opt-in lock for outputs that cannot move yet

Timelocked coins cannot migrate before maturity, however willing the holder is (`S41` lines 87–91). P1 and P2 do not help them.

**Idea (*hypothesis*, `C411`):** while ECC is still sound, the holder registers a post-quantum condition for the output, authorized by the output's own script conditions apart from the timelock. From then on both are required. No other output is affected. This is the "pre-commitment" option already listed in [migration/README.md](../migration/README.md).

**Why it is the least mature plan:**

- An attacker who can already forge the ECC signature could register first. The registration must therefore happen before a break, and the race starts earlier than the timelock ends.
- With several parties, one of them must not be able to lock out the others.
- Presigned transactions that spend the output would stop working.
- It needs permanent consensus state per registered output.

**Passes:** N1 only if every party with a right to the output agrees. It cannot help holders who are unaware, dead or without keys.

### 5.6 What about a rescue path?

A rescue path (commit–reveal, or proof of a seed) is sometimes presented as the gentle option. *Conditional* (`C410`): if the old signature remains sufficient, an attacker who can forge it ignores the rescue path, so the path adds no protection. If the old signature stops being sufficient, N1 fails for holders who cannot use the rescue. Rescue paths are therefore left out of the candidate plans. Research on them stays useful, for example for holders who opt in under P3.

### 5.7 Residual risks

| Risk | P1 | P2 | P3 | Label |
|---|---|---|---|---|
| Exposed legacy coins are stolen after a quantum break (T2) | Yes | Yes | Yes, except registered outputs | Conditional on such a machine |
| The same after a classical break (T1), if `S200`–`S202` hold and their constants fall | Yes | Yes | Yes, except registered outputs | Conditional (`C343`); the preprints are unreviewed (`C340`–`C342`, `C344`) |
| An ECC spend is intercepted before it confirms | Yes | Only until the path is closed | Reduced | Theoretical estimate only (`C298`) |
| A migrated coin has a reused ECC key and an open ECC path | Yes | No, once closed | — | H (`S143` #120) |
| The fallback fails when it is needed | Theft risk only | Self-made freeze possible | Self-made freeze possible | H |
| One wallet bug affects many holders at once | Yes | Yes, worse if they opted in | Yes | H |
| Small coins cannot pay for a post-quantum spend | Yes | Yes | Yes | VF (arithmetic, `C415`) |
| Fees or congestion slow the migration | Yes | Yes | Yes | H, to be simulated |
| Wallet defaults act as a control point | Yes | Yes | Yes | H |
| A later contentious fork restricts coins anyway | Yes | Yes | Yes | H; no plan can prevent it |

### 5.8 The case against these plans

Listed so that readers can weigh them (*hypotheses* from the sources):

- Opt-in protection will not be used at scale, as address reuse shows (`S141` #1).
- Large holdings on a broken scheme harm confidence in every coin (`S141` #1, #80).
- Without an agreed rule, a break would start the restriction debate at the worst moment (`S141` #77).
- Lost coins will never migrate, so voluntary plans leave a permanent prize (`S02` lines 116–122).

Replies in the sources: a mandatory rule may discourage migration itself (`S140` #122, #134, #227); it protects few coins, since older outputs stay exposed (`S140` #122); and wallets can block ECC spends by default after a public break without any consensus rule (`S140` #177).

### 5.9 Link to the open questions of the #33 report

[Section 11](DELVING-3338-design-analysis.md#11-open-questions-for-step-d-39) of that report lists six questions.

| # | Question | Status after this report |
|---|---|---|
| 1 | Can opt-in disabling be bound to a verified recovery path? | **Partly answered.** Level L2 could block closure without a working key. It cannot guarantee future use. Unspecified and unreviewed |
| 2 | Does notice at creation count as consent when a wallet chose the type? | **Open.** §4.3 separates the cases; N4 avoids the problem instead of solving it |
| 3 | What must a backup contain, and how is it tested decades later? | **Open.** P1 stages 0, 2 and 5 state requirements. No standard exists in the sources read |
| 4 | Worst-case validation time of P-521 and SHRINCS on ordinary hardware? | **Open.** Only SLH-DSA was measured, on one laptop (`C385`, `C388`) |
| 5 | Can a hybrid keep stateful retry safety? | **Open.** P1 avoids it by requiring a stateless fallback (S2) |
| 6 | What happens to coins that never migrate? | **Open.** The plans leave them spendable and exposed. This describes a consequence; it is not a judgement that it is acceptable |

---

## 6. Synthetic scenarios for R11 (#11)

### 6.1 Rules

- **Specification only** (`C417`). No simulator exists for these scenarios and nothing was run.
- **Synthetic only.** No chain data, address, real UTXO, wallet file or key. Every fraction below is an arbitrary modelling choice. **None is an estimate of Bitcoin.**
- Results must be reported as ranges over seeds and parameters, never as a forecast or a policy ranking.
- The simulator knows which synthetic coins are "lost" and which are "dormant". Nobody can tell them apart on a real chain, so results must not be turned into a targeting rule.
- Offline, standard-library Python, deterministic for a given seed. No signature needs to be created.

### 6.2 Units and block budget

| Item | Value | Basis |
|---|---|---|
| Block weight limit | 4,000,000 WU | `C382` |
| Reserved per block | 8,000 WU (`DEFAULT_BLOCK_RESERVED_WEIGHT`) | `S40`, `src/policy/policy.h` line 25 |
| Usable weight `U` | 3,992,000 WU | Arithmetic |
| Standard transaction limit | 400,000 WU | `C382` |
| Step | 1 day = 144 blocks. Horizon 7,300 days | Model choice |
| Records `N` | 100,000 synthetic UTXO records | Model choice |
| Population scale `K` | Millions of UTXOs represented: base 50, sweep 10, 50, 200. Each record stands for `K · 10⁶ / N` outputs (500 at `K` = 50) | Model choice, **not an estimate** |
| Migration budget `B_mig` | `144 · U · s · N / (K · 10⁶)` WU per day, where `s` is the share of §6.6. Carries dedicated migrations, emergency moves, post-quantum sweeps, drills and L2 spends (§6.9 steps 4–5) | Definition |
| Background budget `B_bg` | `144 · U · (1 − s) · N / (K · 10⁶)` WU per day. Carries all ordinary spends (§6.9 step 3) | Definition |
| Total | `B_mig + B_bg = 144 · U · N / (K · 10⁶)`: one day of usable block weight, at record scale. Unused budget is not carried over, and neither budget can borrow from the other | Definition |

Budgets are compared as exact rationals. *Verified arithmetic*, rounded, at `K` = 50: total 1,149,696 WU per day; `B_mig` / `B_bg` = 689,818 / 459,878 (`LOW`), 172,454 / 977,242 (`MED`) and 57,485 / 1,092,211 (`CONG`, `STRESS`). At `K` = 200 the same values are divided by 4, and at `K` = 10 multiplied by 5.

### 6.3 Transaction weight

For `n` inputs, `m` new-type outputs, `σ` script-signature bytes and `ω` witness bytes per input, with `c(x) = 1` if `x < 253`, else 3:

```text
W(n, m) = 4 · (8 + c(n) + c(m) + (41 + σ)·n + 43·m) + (2 + n·ω   if the inputs are segwit, else 0)
vsize   = ceil(W / 4)
```

*Verified arithmetic:* the formula gives 444, 846 and 2,514 WU for the P2TR shapes in R38, and 8,274, 8,306, 395,154 and 3,997,982 WU for the E1-128s shapes (`C380`, `C382`). It also gives the 686, 1,188 and 6,417 WU of `C295`.

| Input | `σ` | `ω` | Basis |
|---|---:|---:|---|
| P2TR key path | 0 | 66 | R38 |
| P2WPKH | 0 | 108 | Computed: 72-byte signature, 33-byte key |
| P2PKH (non-segwit transaction) | 107 | — | Computed, same sizes |
| P2WSH 2-of-3 | 0 | 254 | Computed: two 72-byte signatures, 105-byte script |
| New type, secp256k1 leaf, depth 1 | 0 | 136 | From `C295`. Placeholder; not offered by Waystone |
| New type, SHRINCS stateful, smallest (548 B) | 0 | 638 | From `C295`. **Declared size, not reproduced** (`C16`) |
| New type, SHRINCS stateful, largest (4,615 B) | 0 | 4,705 | `S143` #1. **Declared size, not reproduced** |
| New type, SHRINCS stateless (5,777 B) | 0 | 5,867 | From `C295`. **Declared size, not reproduced** (`C16`) |
| New type, E1 SLH-DSA-SHA2-128s, depth 1 | 0 | 7,928 | R38; executed at `1-in-1-out` (`C380`) |
| New type, E1 SLH-DSA-SHA2-128f, depth 1 | 0 | 17,160 | R38, serialization only at depth 1 |

The prototype has no ECC leaf (`C370`), so the depth-1 post-quantum sizes stand in for a tree with one ECC and one post-quantum leaf.

### 6.4 Reference values

*Verified arithmetic* (`C412`, `C413`, `C415`). Blocks are lower bounds for one million inputs: `10⁶ · W / (n · U · s)`, rounded up, ignoring packing losses.

| Transaction | Weight | vB | Fee per input at 1 / 10 / 50 / 100 sat/vB | Blocks per million, `s` = 100% | 60% | 15% | 5% |
|---|---:|---:|---|---:|---:|---:|---:|
| Migrate P2TR, 1-in-1-out | 444 | 111 | 111 / 1,110 / 5,550 / 11,100 | 112 | 186 | 742 | 2,225 |
| Migrate P2WPKH, 1-in-1-out | 486 | 122 | 122 / 1,220 / 6,100 / 12,200 | 122 | 203 | 812 | 2,435 |
| Migrate P2WPKH, 10-in-1-out | 2,934 | 734 | 73 / 734 / 3,670 / 7,340 | 74 | 123 | 490 | 1,470 |
| Migrate P2WPKH, 100-in-1-out | 27,414 | 6,854 | 69 / 685 / 3,427 / 6,854 | 69 | 115 | 458 | 1,374 |
| Migrate P2WSH 2-of-3, 1-in-1-out | 632 | 158 | 158 / 1,580 / 7,900 / 15,800 | 159 | 264 | 1,056 | 3,167 |
| Migrate P2PKH, 1-in-1-out | 804 | 201 | 201 / 2,010 / 10,050 / 20,100 | 202 | 336 | 1,343 | 4,029 |
| Spend with SHRINCS stateful, 548 B † | 1,016 | 254 | 254 / 2,540 / 12,700 / 25,400 | 255 | 425 | 1,697 | 5,091 |
| Spend with SHRINCS stateless † | 6,245 | 1,562 | 1,562 / 15,620 / 78,100 / 156,200 | 1,565 | 2,608 | 10,430 | 31,288 |
| Spend with E1-128s | 8,306 | 2,077 | 2,077 / 20,770 / 103,850 / 207,700 | 2,081 | 3,468 | 13,872 | 41,614 |
| Spend with E1-128f | 17,538 | 4,385 | 4,385 / 43,850 / 219,250 / 438,500 | 4,394 | 7,323 | 29,289 | 87,866 |

† Declared size, not reproduced. All spends are 1-in-1-out.

Observations:

- Joining 10 P2WPKH inputs saves about 40% of the migration weight per coin. Joining 100 saves only a little more, and it links the inputs.
- Joining inputs saves little on post-quantum spends: 6,052 WU per input at 10 inputs, against 6,245. Each input carries its own signature. `S140` #196 describes rules that share one signature; they are not modelled here.
- A stateless SHRINCS spend at 10 sat/vB costs 1% of the value of a 1,562,000 sat coin, and the full value of a 15,620 sat coin.
- Two forum capacity figures agree with this arithmetic (`C414`). `S140` #50: 170 million outputs at 80–134 vB give 94 to 158 days of full blocks ("roughly 3–5 months"). `S140` #196: 161.7 million outputs, five per owner, stateless, give about 1,705 days ("about 1,700"). **The output counts were not checked and are not inputs to this model.**

### 6.5 Cohorts

All values are arbitrary. Counts are exact, by largest remainder. Input types are split 25% P2TR, 45% P2WPKH, 20% P2PKH and 10% P2WSH in every cohort, independently of value.

| Cohort | Records | Outputs per owner | Reused-key probability `r` | Behaviour |
|---|---:|---:|---:|---|
| `ACT` active holders | 40,000 | 4 | 0.20 | Spends each coin with daily probability `h` = 1/120. Wallet ready after a geometric delay, mean 180 days. Dedicated migration with daily probability `q` = 1/90 once ready |
| `BAT` synthetic batchers and exchanges | 10,000 | 500 | 0.50 | `h` = 1/30, spends batched (§6.9 step 3). Ready delay mean 120 days. `q` = 1/14 |
| `DOR` dormant and cold storage | 25,000 | 4 | 0.30 | Returns with daily probability 1/1,095. On return, migrates with probability `p` |
| `TLK` timelocked | 2,000 | 1 | 0.10 | Cannot move before a maturity drawn uniformly from day 0 to 3,650, then behaves like `ACT` |
| `LOST` lost keys | 23,000 | 4 | 0.30 | Never acts |

Value of each record in satoshis:

| Cohort | 10⁴ | 10⁵ | 10⁶ | 10⁷ | 10⁸ | 10⁹ |
|---|---:|---:|---:|---:|---:|---:|
| `ACT` | 0.30 | 0.35 | 0.25 | 0.08 | 0.02 | 0 |
| `BAT` | 0.05 | 0.20 | 0.35 | 0.25 | 0.10 | 0.05 |
| `DOR` | 0.15 | 0.25 | 0.30 | 0.20 | 0.09 | 0.01 |
| `TLK` | 0 | 0.10 | 0.30 | 0.35 | 0.20 | 0.05 |
| `LOST` | 0.35 | 0.25 | 0.20 | 0.12 | 0.07 | 0.01 |

*Check:* the resulting value shares are 6.7%, 33.9%, 28.7%, 7.9% and 22.8%, in the order above.

**Exposure**, following the classes of the `S66` draft: P2TR is exposed at rest. The other legacy types are exposed at rest with probability `r`, otherwise only when spent. With these inputs, 45.7% of records and 50.9% of value start exposed at rest. **These numbers follow from the synthetic inputs and say nothing about Bitcoin.**

### 6.6 Fee regimes and holder limits

| Regime | Feerate (sat/vB) | Share `s` for migration |
|---|---:|---:|
| `LOW` | 1 | 60% |
| `MED` | 10 | 15% |
| `CONG` | 50 | 5% |
| `STRESS` | 100 | 5% |
| `CYCLE` | Repeats 60 days `LOW`, 20 days `MED`, 10 days `CONG` | As above |

**Base regime:** `MED` until `T_b`. From the day after `T_b` every run uses `STRESS`, whatever its regime before the break (§6.9 step 5). `STRESS` is never used before a break.

A holder acts only if both limits hold; otherwise the action is retried at the next opportunity. Which records are tested, and in what order, is fixed by the affordable-selection rule of §6.9, so a record that fails these limits never blocks a record of the same owner that passes them. A queued transaction is tested again on the day it is processed (queue-fees rule, §6.9).

| Limit | Up to and including day `T_b` (or always, if no break) | From the day after `T_b` |
|---|---|---|
| Feerate cap (sat/vB) | `ACT` 20, `DOR` 20, `TLK` 50, `BAT` 100 | 100 for every cohort except `LOST`. **The earlier caps are lifted**, so no cohort is blocked by the feerate alone |
| Fee at most `φ` of the value moved | Base 2%, sweep 0.5%, 2%, 10% | 50% for every cohort except `LOST` |

*Verified arithmetic* at 100 sat/vB and `φ` = 50%, for 1-in-1-out transactions: an ECC emergency move (11,100 to 20,100 sat) or a spend with the smallest SHRINCS stateful signature (25,400 sat) is affordable from the 10⁵ sat value step; a spend with the largest SHRINCS stateful signature (127,100 sat), SHRINCS stateless (156,200), E1-128s (207,700) or E1-128f (438,500) from the 10⁶ step. With the values of §6.5, 49.7% of non-`LOST` records are at 10⁶ sat or more and 29.2% at 10⁵. Records below the threshold stay where they are and are reported under M9; those whose fee would exceed their whole value are "uneconomic" in M6.

### 6.7 Parameters

| Symbol | Meaning | Base | Sweep |
|---|---|---:|---|
| regime | Fee regime of §6.6 before `T_b` | `MED` | `LOW`, `MED`, `CONG`, `CYCLE` |
| overlay | Policy overlay of §6.8 | V | V, O, X, D |
| O level | Closure condition under O | L1 | L0, L1, L2 |
| X timing | Closure day under X | late | early, late |
| `p` | Probability that a legacy spend creates a new-type output | 0.6 | 0.3, 0.6, 0.9, 1.0 |
| ready delay | Multiplier on the mean delays of §6.5 | 1 | 0.5, 1, 4 |
| `n_ACT` | Inputs per dedicated migration of `ACT` and `TLK` (§6.9 step 4), and per step 5 action after `T_b` | 1 | 1, 4 |
| `n_BAT` | Same for batchers | 10 | 1, 10, 100 |
| `n_DOR` | Inputs per step 5 action of a returning `DOR` record after `T_b`. **No effect without a break**: `DOR` has no dedicated migration and spends 1-in-1-out in step 3 | 1 | 1, 4 |
| `u` | Probability that an owner's fallback works, before testing | 0.8 | 0.5, 0.8, 0.95, 1.0 |
| `κ` | Share of broken fallbacks caught by the wallet check | 0 | 0, 0.5, 0.9 |
| `g` | Share of owners hit together by one shared wallet bug | 0 | 0, 0.2 |
| `d` | Share of owners who make one on-chain recovery drill | 0 | 0, 0.1, 1.0 |
| `o` | Share of owners who opt in (overlay O) | 0.1 | 0.1, 0.5, 0.9 |
| `ρ` | Share of unmigrated owners covered by a rescue (overlay D) | 0.5 | 0, 0.5, 0.9 |
| `T_b` | Day of the ECC break | none | none, 365, 1,095, 2,555 |
| `A` | Attacker capacity: outputs taken per day for each million outputs represented. In records: `A · N / 10⁶` per day (§6.9 step 7) | 1,000 (100 records per day) | 10 (1 record per day), 1,000, unlimited |
| `p_s` | Chance that an ECC spend after the break is intercepted | 0.03 | 0, 0.03, 0.615, 0.966 |
| scheme | Post-quantum input size | E1-128s | The five post-quantum rows of §6.3: SHRINCS stateful smallest and largest, SHRINCS stateless, E1-128s, E1-128f. The ECC rows are never a scheme |

The non-zero values of `p_s` are the modelled probabilities recomputed in `C298`. They come from a theoretical paper and are used only as sweep points. Fallback state (`u`, `κ`, `g`, `d`) is drawn **per owner**, because a wallet fault affects all of an owner's outputs. An owner's fallback works if the draw for `u` succeeds, or if the fault is caught (`κ`) or found by a drill (`d`) while ECC still works. It fails whatever those draws give if the owner is in the `g` group, unless a drill finds the fault.

### 6.8 Policy overlays

R11 asks for competing ownership policies. Each overlay runs on the same seeds. They are compared by outputs, not ranked.

| Overlay | Rule |
|---|---|
| **V** voluntary (P1, A1, A5) | No path is ever disabled |
| **O** opt-in (P2, A3) | Opted-in owners close the ECC path of their new-type records on day `T_b − 30`, or on day 1,095 if there is no break. Records they move to the new type later are created closed under the same condition. At L0 closure always works. At L1 and L2 closure needs a working fallback. At L2 each owner also pays for one post-quantum spend: on the closure day, the owner's lowest-numbered new-type record that passes the fee limits alone (affordable selection, §6.9) is spent 1-in-1-out through its post-quantum path into a new-type record of the same owner, same value less the fee (weight `W(1, 1)` with the scheme's `ω`). This spend is queued in the migration queue, uses `B_mig` and the fee limits of §6.6, and is retried on the next day if no record passes or if it is cancelled. The owner's closure takes effect on the day it is processed; until then the ECC path stays open. An owner none of whose new-type records ever passes alone never closes; R11 reports these owners. An owner with no new-type record on the closure day applies these rules on the day after its first new-type record is created |
| **X** mandatory in the new type (A2, A4b) | All ECC paths of new-type outputs close on day `T_b − 180` (early) or `T_b + 30` (late). If there is no break, also run closure on day 1,825 |
| **D** fixed date on legacy (A4a) | From day 1,111 (160,000 blocks), legacy spends may only create new-type outputs. From day 1,841, legacy spends need a rescue, available to a share `ρ` of owners in each cohort except `LOST` |

The base overlay is V. When O or X runs without a stated variant, O uses L1 and X uses late (§6.7).

P3 is not simulated until its rules are defined. `TLK` results under V show the size of the gap that it targets.

### 6.9 Daily order

"After `T_b`" means from day `T_b + 1`. With no break, steps 5 to 7 never apply. Six rules apply to every step below and to the L2 spends of §6.8.

**Record numbers.** The initial records are numbered 1 to `N` by cohort, in the order of §6.5, and owner by owner within a cohort. Owners are numbered 1 to 24,020 in the same order (10,000 `ACT`, 20 `BAT`, 6,250 `DOR`, 2,000 `TLK`, 5,750 `LOST`). A record that replaces one record (step 3, drills, L2 spends) keeps its number. A record made by merging several records (steps 4 and 5) takes the lowest of their numbers, and the other numbers are retired. A number therefore names at most one live record, in every overlay. A record created on a day can be drawn or chosen only from the next day.

**Input path.** A legacy input uses its row of §6.3. Drills and L2 spends always use the post-quantum path. Every other new-type input is spent according to the state of its ECC path, not the date:

| New-type input | Owner's fallback works | Owner's fallback broken |
|---|---|---|
| ECC path closed | Post-quantum path, scheme's row | **Frozen**: no step can select it (M6) |
| ECC path open, up to and including day `T_b` | secp256k1 leaf row (`ω` = 136) | secp256k1 leaf row |
| ECC path open, after `T_b` | Post-quantum path, scheme's row | secp256k1 leaf row |

**ECC path of a new record.** A new-type record is created with an open ECC path, except that it is created closed if it is the output of a post-quantum sweep (step 5), if it replaces a record whose ECC path was closed, if it belongs to an opted-in owner whose closure has taken effect (overlay O, §6.8), or if it is created on or after the closure day of overlay X. A closed path never reopens.

**Reservation.** When a transaction is queued (steps 4 and 5, L2 spends), all its input records are reserved until it is processed or cancelled. Every rule that draws or chooses records, in steps 3 to 5 and §6.8, considers only records that are neither reserved nor frozen (by the input path rule, or a legacy record without rescue under overlay D). A queued transaction is **cancelled**, with no weight and no fee, as soon as one of its inputs is taken in step 7 or can no longer be spent through the path it was queued with (a closure took effect meanwhile), or if it fails the queue-fees rule below. Its other input records are released unchanged and can be chosen again from the next day.

**Affordable selection.** A record *passes alone* if a 1-in-1-out transaction spending it for the intended action, with its input row from the input path rule, meets both limits of §6.6 on that day. Every rule that chooses records for a queued transaction (dedicated migrations and drills in step 4, step 5 actions, L2 spends of §6.8) applies this rule:

- *First record.* The lowest-numbered eligible record of the owner **that passes alone**, not merely the lowest-numbered eligible record. For a returning `DOR` record in step 5, it is that record if it passes alone.
- *Grouping.* Other eligible records of the same owner (and, where required, the same action and input type) are then tried in increasing record number. Each joins only if the transaction with it still meets both limits of §6.6 and the batching rule (step 4), up to `n` inputs; a record that would break a limit is skipped and stays eligible.
- *Nothing passes.* An owner with no eligible record that passes alone does nothing that day: a holder draw is lost, and a drill or L2 spend is retried on the next day (a drill only while that day is before `T_b`).

A record that fails §6.6 therefore never blocks a record of the same owner that passes. Each processed action removes its inputs from the set eligible for that action, and step 5 re-admits a coin at most once (*Termination*, step 5). At a constant feerate, every record that passes alone is therefore chosen after finitely many processed actions of its owner, unless it is taken in step 7 first. Without fee limits (`SC-00`) every record passes, and the rule reduces to lowest numbers first. Step 3 is not affected: each drawn record is tested on its own.

**Queue fees.** A queued transaction pays the feerate of the day it is processed, not of the day it was queued, and its fee is computed on that day. When it reaches the head of the queue it is tested again against the limits of §6.6 that apply on that day (feerate cap and `φ`, or the post-break limits). If it fails, it is cancelled (Reservation rule), uses no weight, and processing goes on with the next transaction. This can happen only if the regime changed between queueing and processing: under `CYCLE`, or for a transaction queued up to day `T_b` and processed after it. *Verified arithmetic:* a 10⁴ sat P2WPKH migration pays 122 sat at `LOW`, within `φ` = 2%, but 12,200 sat at 100 sat/vB, above the post-break 50%. After `T_b` the regime stays `STRESS`, so a transaction queued after `T_b` is never cancelled for fees, and nor is one queued and processed under the same regime.

1. Apply overlay rules that start today.
2. Update readiness, returns and maturities. Each `ACT`, `BAT` and `TLK` holder's ready day `R` is drawn once (stream `readiness`) as a geometric variable on 1, 2, 3, … with success probability 1 / (mean delay of §6.5 × ready-delay multiplier), so its mean is that product (`TLK` uses the `ACT` mean). A holder ready on day `R` can act from day `R + 1`.
3. **Ordinary spends, within `B_bg`.**
   - *Draws.* Each record that its holder can spend today, and that is neither reserved nor frozen, is drawn if its daily draw `U(activity, t, k)` (Randomness, below) is below its cohort's daily probability: `h` for `ACT` and `BAT`, `ACT`'s `h` for a mature `TLK` record, the return probability for `DOR` (§6.5), each multiplied after `T_b` as in step 5. `LOST` records are never drawn. A drawn record must also pass the fee limits of §6.6.
   - *Shape.* A drawn record is replaced by one record of the same owner, cohort and value, less its fee. The new record is new-type if the old one was; otherwise it becomes new-type if `U(newtype, t, k) < p` and the wallet is ready (for `DOR`, on return), and keeps its legacy type if not. `ACT`, `DOR` and `TLK` make one transaction per record, of weight `W(1, 1)`. `BAT` records drawn on the same day, of the same owner and input type, are grouped `n_BAT` at a time (batching rule below) into transactions of `n` inputs and `n` outputs, `W(n, n)`. Batching shares only the transaction overhead; records are not merged.
   - *Weight.* The full transaction weight is counted: `W` of §6.3 with the input's `σ` and `ω`, less 48 WU for each P2WPKH output and 36 WU for each P2PKH output that stays legacy (P2TR and P2WSH outputs: 0). A new-type input follows the input path rule above.
   - *Budget.* Transactions are taken in increasing order of `U(order, t, k)`, where `k` is the lowest record number among the transaction's inputs, ties by `k`. Each is included if it fits in what remains of `B_bg`; otherwise it is skipped, its records stay unchanged, and they can be drawn again on a later day. The fee is the feerate times `vsize`, split equally among the transaction's records in integer satoshis, with the remainder paid by the lowest record number.
   - *Rates.* *Verified arithmetic*, ignoring fee limits and counting every `TLK` record as mature (an upper bound): before a break, with legacy inputs or new-type inputs on an open ECC path, the expected ordinary weight is at most 17% of `B_bg` at `K` = 10 and at most 85% at `K` = 50, in every regime of §6.6, for every `n_BAT` of §6.7, and whether all records are legacy or all new-type. At `K` = 200 it is 1.28 to 3.40 times `B_bg`, so the budget binds and `SC-06` reports it (M3). A closed ECC path (overlays O and X) puts a new-type input on the post-quantum row even before a break: if every record were new-type and closed, E1-128s inputs would give 5.4 to 12.8 times `B_bg` at `K` = 50 over the regimes of §6.6. Under O and X the budget can therefore bind before a break, and `SC-10` and `SC-11` report it (M3). After `T_b`, tenfold activity and post-quantum input weights make it bind at every `K`. This is intended: ordinary spends then compete for space instead of passing for free.
4. **Migration queue, within `B_mig`.**
   - *Dedicated migrations.* A ready holder (`ACT`, `BAT`, mature `TLK`) starts one on day `t` if `U(migrate, t, owner number) < q`. Its first record is the owner's lowest-numbered legacy record that passes alone, and up to `n − 1` other legacy records of the same owner and input type join it in increasing record number (affordable selection and batching rules), into one transaction of weight `W(n, 1)`. The records merge into one new-type record, their summed value less the fee. In `SC-00` only, `n` is unlimited and one draw starts one dedicated migration for each input type the owner still holds (§6.11).
   - *Drills.* An owner in the share `d` makes one drill on the day after its first new-type record exists, if that day is before `T_b`: a 1-in-1-out post-quantum spend of its lowest-numbered new-type record that passes alone (affordable selection) into a new-type record of the same owner and value, less the fee.
   - *Order.* All of these, the L2 spends of §6.8 and the transactions of step 5 go into one first-in, first-out queue. Transactions added on the same day are appended in this order: dedicated migrations, ECC emergency moves, post-quantum sweeps, drills, then L2 spends; within each kind, by the lowest record number among their inputs. Dedicated migrations and step 5 actions never start on the same day. This order is a model choice. The head of the queue is first tested under the queue-fees rule and removed if cancelled; otherwise it is included if it fits in what remains of `B_mig`, and if it does not fit, processing stops for the day. Queued records are reserved (rule above).
   - *Batching rule.* It applies to every grouped transaction in steps 3 to 5. A group of up to `n` records is cut to the largest `n' ≤ n` whose transaction weight is at most `min(400,000, B)`. In step 3, `B` is the day's `B_bg`. In the queue, `B` is `B_mig` at the smallest share `s` the run can reach: that of its regime, or 5% if the run uses `CYCLE` or has a break. With an unlimited budget (`SC-00`), `B` is unlimited. Every queued transaction therefore fits in an empty day, and the head never blocks for good. Leftover records form further groups. A run in which one record alone does not fit (`n'` would be 0) is a **configuration error** and stops.
   - *Configuration check.* *Verified arithmetic:* this error cannot arise in `SC-00` to `SC-13`. The largest one-input transaction is 17,538 WU (E1-128f). The smallest `B_mig` in a run that can queue a post-quantum transaction is 57,485 WU (`K` = 50, `s` = 5%). At `K` = 200 (`SC-06`, which has no break, no drill and no L2 spend) it is 14,371 WU, against at most 804 WU for one legacy input. The smallest `B_bg` is 114,970 WU (`K` = 200, `LOW`). At `K` = 50 with a break, the rule gives `n'` ≤ 7 for E1-128s, 3 for E1-128f and 9 for SHRINCS stateless; the 400,000 WU limit alone would give 49, 23 and 66.
5. **After `T_b`.** The regime is `STRESS` and the post-break limits of §6.6 apply: the earlier feerate caps are lifted, and fees up to 50% of value are accepted. In every cohort except `LOST`, the daily probabilities `h`, `q` and the `DOR` return probability are multiplied by 10, capped at 1. When a holder would start a dedicated migration (step 4, same draw `U(migrate, t, owner number)`), or a `DOR` record returns (step 3), it instead takes one step 5 action, if it has an eligible record that passes alone:
   - **Post-quantum sweep.** Eligible: new-type records that still have an open ECC path, if the owner's fallback works. They are spent through the post-quantum path into one new-type record with no ECC path (`W(n', 1)` with the scheme's `ω`). A record whose ECC path is already closed, including every sweep output, is never swept.
   - **ECC emergency move**, while that path is open. Eligible: legacy records of any owner; and, if the owner has no working fallback, new-type records with an open ECC path that are exposed at rest (step 7). They are spent through the ECC path (`W(n', 1)`; a new-type input uses the secp256k1 leaf row) into one new-type record whose key is not reused, so it is not exposed at rest.
   - *Choice and grouping.* By the affordable-selection rule: the first record is the returning `DOR` record, or for a holder draw the lowest-numbered record that is eligible for either action and passes alone for it; the action is the one it is eligible for. Up to `n − 1` other eligible records of the same owner, action and input type join it in increasing record number, each only if the transaction still meets §6.6 (affordable selection and batching rules), with `n` = `n_ACT` (also for `TLK`), `n_BAT` or `n_DOR`. A holder draw with no eligible record that passes alone does nothing. A returning `DOR` record that is not eligible, or does not pass alone, makes the ordinary spend of step 3 instead, under the fee limits of §6.6. The transaction goes into the queue of step 4.
   - *Termination.* The output of an emergency move is never eligible for another one: it is new-type and not exposed at rest. The output of a sweep is never swept: it has no ECC path, and nor do the records that later replace it. Between two ordinary spends, a coin therefore passes through step 5 at most twice (an emergency move, then a sweep if the owner's fallback works), and step 5 never re-queues its own outputs. New eligible records arise only from ordinary spends (step 3).
   - *Verified arithmetic:* at `K` = 50 and `s` = 5%, at most 6 E1-128s, 3 E1-128f or 9 SHRINCS stateless one-input sweeps fit in one day.
6. Each ECC spend after `T_b`, ordinary or queued, is intercepted on the day `t` it is processed if `U(intercept, t, k) < p_s`, where `k` is the lowest record number among its inputs.
7. **Attacker**, after `T_b`. Its record capacity accumulates as `c_t = c_{t−1} + A · N / 10⁶`, starting from `c_{T_b} = 0`. It takes up to `⌊c_t⌋` records, highest value first and ties by record number, among those exposed at rest and still spendable by ECC; then `c_t` keeps only its fractional part, so unused whole capacity is not carried over. With `A` unlimited it takes every such record. A new-type record counts as exposed at rest if it has an open ECC path and its key was reused (probability `r`, drawn at creation as `U(reuse, t, k) < r` for the new record `k`; an emergency-move output is never reused). The same draw decides reuse for a P2WPKH, P2PKH or P2WSH output that stays legacy in step 3. *Verified arithmetic:* `A` = 10 and 1,000 give 1 and 100 records per day; with `K · 10⁶ / N` outputs per record, that is `A · K` outputs per day, as defined in §6.7.
8. Assign each record to one state and store the metrics.

**Randomness.** Seeds 39001 to 39020. The overlays and sweep points of one seed are paired runs: wherever two runs ask the same question about the same record or owner on the same day, they must get the same draw. Draws are of two kinds.

- *Set-up draws*, made once before day 1. Each stream has its own `random.Random(f"{seed}:{stream}")`, consumed in increasing record or owner number for every record or owner, whatever the overlay: `types` and `values` (§6.5), `exposure` (initial key reuse, §6.5), `readiness` (step 2), `maturity` (`TLK`), `fallback` (`u`, `κ`, `g` and `d`, in this order, per owner), `optin` (`o`, overlay O) and `rescue` (`ρ`, overlay D).
- *Daily draws*, keyed rather than sequential. For stream `x`, day `t` and key `k`, `U(x, t, k)` is word `k` (counting from 1) of `random.Random(f"{seed}:{x}:{t}").randbytes(4 · M)`, read as unsigned 32-bit little-endian integers and divided by 2³². `M` is `N` for record keys and 24,020 for owner keys. An event of probability `π` happens if `U < π`. The streams are `activity` (step 3, key: record), `newtype` (`p`, step 3, key: record), `reuse` (step 7, key: the new record), `migrate` (`q`, steps 4 and 5, key: owner), `order` (step 3, key: lowest input record) and `intercept` (`p_s`, step 6, key: lowest input record).

A daily draw does not depend on how many other draws were made that day. An overlay that closes, freezes, reserves or merges records therefore does not shift the draws of any other record or owner, and a record or owner that is eligible on the same day in two runs gets the same draw in both. Each question is asked at most once per stream, day and key: a number names one live record (record-number rule), a record created on a day is not drawn or chosen before the next day, and a reserved record is not drawn in step 3. Choice, grouping, queue order and the attacker are deterministic and use no other randomness. Pairing aligns the draws; it does not make paired runs equal once an overlay changes which records exist or are eligible.

### 6.10 Outputs

| Metric | Definition |
|---|---|
| **M1** migration time | Per cohort: days until 50%, 90% and 95% of records, and of value, are in the new type. "Not reached" is a valid result |
| **M2** fee cost | Total satoshis and share of value moved, per cohort, with median and 95th percentile per owner. Dedicated migrations, ordinary spends, drills and fallback sweeps are reported separately |
| **M3** mempool pressure | Migration queue in WU, and as a multiple of `B_mig`: maximum, and days above one. Queued transactions cancelled, by cause: input taken, path closed, fee test at processing (§6.9). Background: daily use of `B_bg`, and share of drawn ordinary spends skipped for lack of space |
| **M4** UTXO set | Change in record count and in `scriptPubKey` bytes (34 for the new type, P2TR and P2WSH; 22 for P2WPKH; 25 for P2PKH) |
| **M5** residual exposure | Share of records and value exposed at rest, and exposed only on spend, on days 365, 1,095, 1,825, 3,650 and 7,300 |
| **M6** final state | Exactly one of: kept; taken from a holder; taken from `LOST`; frozen without consent; frozen by own opt-in; uneconomic (fee above 100% of value); lost and untouched |
| **M7** blocked holders | Overlay D: owner-days on which a holder with valid keys cannot spend because the wallet is not ready |
| **M8** node cost | Witness and block bytes. Post-quantum verifications multiplied by the `C385` one-host medians (0.601 ms per input for E1-128s, 1.712 ms for E1-128f). SHRINCS time is reported as **unknown** |
| **M9** exclusion | Share of owners whose coins stay legacy because of a fee limit, by value step |

"Taken from a holder" and "frozen without consent" must always be shown side by side, as must "taken from `LOST`". Showing only one of them would favour one side of §4.

### 6.11 Scenarios

Each uses the base values of §6.2, §6.6 and §6.7 unless stated: `K` = 50, regime `MED` before any break, overlay V, `T_b` none, scheme E1-128s.

| ID | Purpose | Settings |
|---|---|---|
| **SC-00** | Check against closed forms | No fee limits, unlimited `B_mig` and `B_bg`, `T_b` none. `n_ACT` and `n_BAT` unlimited: one draw of `q` starts one dedicated migration for each input type the owner still holds, so it moves all the owner's legacy records (groups are cut only by the 400,000 WU limit of the batching rule) |
| **SC-01** | Quiet fees | `LOW`, V |
| **SC-02** | Medium fees | `MED`, V |
| **SC-03** | Congestion | `CONG`, V |
| **SC-04** | Changing fees | `CYCLE`, V |
| **SC-05** | Batching | `MED`; all combinations of `n_ACT` and `n_BAT`. `n_DOR` is not swept here: it has no effect without a break (§6.7). It varies in the Latin hypercube samples below, which use `T_b` = 1,095 |
| **SC-06** | Population size | `K` sweep under `LOW`, `MED`, `CONG` |
| **SC-07** | Wallet defaults | `p` sweep with each ready-delay value |
| **SC-08** | Dormancy | `DOR` return rate 1/365, 1/1,095, 1/3,650 per day; `TLK` maturity range 3,650 and 7,300 days |
| **SC-09** | Break without disabling | V; full `T_b` × `A` × `p_s` sweep |
| **SC-10** | Overlay comparison | V, O (L0, L1, L2), X (early, late), D; `T_b` sweep including none; `u` and `ρ` sweeps |
| **SC-11** | Recovery quality | `u` × `κ` × `g` × `d` under V, O (L0, L1, L2) and X (early, late); `T_b` = 1,095 |
| **SC-12** | Second wave | V; `T_b` = 365, 1,095 and 2,555; each of the five post-quantum schemes of §6.3. On day `T_b + 1`, every `ACT`, `BAT` and mature `TLK` owner whose fallback works queues sweeps (step 5), under the affordable-selection rule of §6.9, until none of its new-type records that still have an open ECC path and are not reserved passes alone, instead of waiting for a draw with probability `q`. Records that do not pass alone stay unswept and are reported under M9. `DOR` records sweep only when they return |
| **SC-13** | Small coins | `φ` sweep under each of `LOW`, `MED` and `CONG`; report M9 |

**Sensitivity:** first vary one parameter at a time over its sweep. Then draw 200 Latin hypercube samples (seed 39000) over the numeric parameters of §6.7, for each of V, O (L1), X (late) and D with `T_b` = 1,095 and the base regime. Report which parameters drive M1, M5 and M6.

### 6.12 Checks that R11 must pass

| Check | Expected |
|---|---|
| Weights | Every value listed in §6.3 and §6.4, exactly |
| Conservation | Values in all M6 states plus fees equal the initial total, in integer satoshis, every day |
| Block budget | Every day, the weight processed from the migration queue is at most `B_mig`, ordinary spend weight is at most `B_bg`, and their sum is at most `144 · U · N / (K · 10⁶)`, one day of usable block weight at record scale |
| Transaction size | No transaction exceeds `min(400,000, B)` of the batching rule (§6.9 step 4), and no run in `SC-00` to `SC-13` stops with a configuration error |
| Post-break limits | After `T_b`, no action of a cohort other than `LOST` is refused because of a feerate cap. Every eligible record at 10⁶ sat or more passes alone for a sweep with each of the five schemes, and every eligible record at 10⁵ sat or more passes alone for an emergency move (§6.6). So no holder draw after `T_b` does nothing while its owner holds such a record that is neither reserved nor frozen |
| Affordable selection | The first record of every queued transaction is the lowest-numbered eligible record of its owner that passes alone. Every queued transaction meets §6.6 on the day it is queued, and every processed one on the day it is processed. No transaction queued after `T_b` is cancelled for fees |
| Paired draws | Runs of one seed give the same `U(x, t, k)` for every stream, day and key. Every overlay gives the same state as V on every day before its first rule applies (§6.8) |
| `LOST` | No `LOST` record ever migrates |
| Overlay V | "Frozen without consent" and "frozen by own opt-in" are zero |
| Overlay O at L1 or L2 | "Frozen by own opt-in" is zero, since the model has no key loss after closure. This is a **model limit**, not evidence that P2 is safe |
| SC-00, `DOR` | 50% and 90% migrated after 1,265 and 4,202 days for `p` = 0.6, within sampling error (below): `ln(1 − x) / ln(1 − p/1,095)` |
| SC-00, `ACT` and `BAT` | Mean migration day 242.3 and 131.1 for `p` = 0.6, within sampling error (below): mean ready day `R` plus `1 / (1 − (1 − p·h)(1 − q))`, with `h` and `q` of §6.5 (1/120 and 1/90 for `ACT`; 1/30 and 1/14 for `BAT`). It holds because in `SC-00` one draw of `q` moves all the owner's legacy records (§6.11), so each record migrates with that daily probability from day `R + 1` (§6.9 step 2). With the base `n_ACT` = 1 and `n_BAT` = 10, an owner's records wait for several draws and the mean is longer; that case is not a check |
| Reservation | No record is an input of two queued transactions at once, and no reserved or frozen record is spent in step 3 |
| Step 5 | No record with a closed ECC path is swept, and no output of an emergency move is the input of another emergency move |
| Capacity | With all records queued on day 0, one input each, `K` = 50 and the type mix of §6.5: 81 days at 60%, 322 at 15%, 964 at 5%, within one day |
| Reproducibility | Same seed and parameters give identical output files |

**Sampling error in `SC-00`.** The independent unit is the seed, not the record: an owner's records share the ready day `R` and the draws of `q`, and `BAT` has only 20 owners per seed. A closed form passes if it lies within 4 standard errors of the mean of the 20 per-seed values, the standard error being the standard deviation of those 20 values divided by √20. A tolerance computed as if the 10,000 `BAT` or 40,000 `ACT` records were independent would be far too narrow. *Verified arithmetic:* the ready day alone gives a per-seed standard deviation of the mean migration day of `√(1 − 1/120) · 120 / √20` = 26.7 days for `BAT` and `√(1 − 1/180) · 180 / √10,000` = 1.8 days for `ACT`. Four standard errors over 20 seeds are therefore at least 23.9 days for `BAT`, so this check is coarse, and at least 1.6 days for `ACT`.

### 6.13 Model limits

- The population is closed: no new coins, no transfers between cohorts, no price effects.
- Feerates are imposed. The model does not find a market price, so it cannot show how far migration demand itself raises fees.
- The split of block space between `B_mig` and `B_bg` is fixed by `s`. Skipped ordinary spends and queue priority (§6.9 step 4) are fixed rules, not miner or user behaviour.
- Holders act by fixed probabilities. Real holders react to news, defaults and each other.
- Records are chosen by a fixed affordability rule, lowest numbers first (§6.9). Real wallets use other coin selection.
- After a break, holders choose between a sweep and an emergency move knowing whether their fallback works (§6.9 step 5). Real holders may not know until a spend fails.
- Key loss over time, multisig policies, Lightning, presigned transactions, reorganizations and miner behaviour are not modelled.
- The attacker model is a simple rate and not a cost estimate.

---

## 7. Limits of this report

1. It covers only the pinned sources. The mailing-list posts on the Tripwire and on miner lockdown were not read (`U33-3`), nor were the original posts that `S07` and `S41` summarize.
2. Forum threads are live. The pages used were downloaded again on 2026-12-21 and matched the recorded hashes, but later edits are possible (`U33-2`).
3. The matrix in §3 is mostly reasoning. Nothing in it was measured.
4. Tests N1–N5, proof level L2 and plans P2 and P3 are this report's own proposals. They have no specification, no code and no review.
5. The report was written by an AI agent. Review by another AI model is not independent human expert review.

**Explicit statement:** no migration policy, disabling rule, output design or cryptographic primitive is selected here. The treatment of unmigrated coins without the holder's consent remains an open question. Independent human expert review (G2 and G5) is required before any security claim or upstream step.
