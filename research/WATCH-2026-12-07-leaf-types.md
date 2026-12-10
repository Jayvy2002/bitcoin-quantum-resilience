# Watch report (2026-12-07): ECC/PQC leaf-type separation, ECC-disable semantics, and P2MR script constraints

**Tracking:** [issue #24](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/24) · **Roadmap input:** R08 (candidate shortlist) and R09 (experimental output and resource pricing) in [docs/ROADMAP.md](../docs/ROADMAP.md).
**Evidence registers:** [research/SOURCES.md](SOURCES.md) (`S01`, `S04`, `S07`, `S08`, `S36`, `S41`, `S63`–`S68`, `S100`–`S101`, and new pins `S120`–`S122`) · [research/CLAIMS.md](CLAIMS.md) (`C01`–`C39`, `C100`–`C105`, `C180`, `C203`–`C208`, `C230`–`C233`, `C240`–`C242`, and new rows `C260`–`C271`).
**Policy baseline:** [docs/CHARTER.md](../docs/CHARTER.md), [docs/THREAT_MODEL.md](../docs/THREAT_MODEL.md), and [ADR 0002](../docs/decisions/0002-verification-first.md) (verification-first, no authority as an argument, self-custody as a design criterion).

> **Non-selection and non-safety notice:** This document is a research watch and design-space survey only. **No output design, leaf-version architecture, ECC-disabling policy, stack-handling encoding, or cryptographic primitive is selected here.** Nothing in this report is a security claim, a consensus specification, or a production recommendation. All specification checks below are readings of pinned text and local arithmetic; no script interpreter or regtest node was executed, and no independent human expert review has taken place yet ([security gates](../security/README.md)).

---

## 1. Frozen source state and thread evolution

This report builds on the already-merged watch pins ([PR #28](https://github.com/Jayvy2002/bitcoin-quantum-resilience/pull/28): `S60`–`S68`, `C200`–`C208`) and the C103 re-verification ([PR #31](https://github.com/Jayvy2002/bitcoin-quantum-resilience/pull/31): `S100`–`S101`, `C240`–`C242`). Existing pinned artifacts are reused without re-pinning; newly read discussion states are pinned in the reserved range `S120`–`S122`.

| Source | Artifact | Revision / state at read time | Status in this register |
|---|---|---|---|
| `S63` → `S120`–`S121` | Delving Bitcoin topic #3288, *"Separate leaf types for ECC and PQC scripts"* | Evolved from **6 posts** (2026-12-07, issue #24 opening) to **19 posts** (`9417`–`9789`, last post `2026-12-09T21:58:08Z`, `S63`) to **21 posts** (`9417`–`9853`, last post `2026-12-10T10:43:10Z`, retrieved `2026-12-10T14:00Z`). Posts 1–19 are unchanged from `S63`. Two new posts were added: post #20 (`9801`) opposing mandatory PQC/disabling, and post #21 (`9853`) proposing per-key prefix/length versioning on `CHECKSIG*` with opt-in tripwire and linking Delving #3128. | **Verified fact** (`C260`). Pinned as Wayback `id_` captures of the Markdown exports (`S120` page 1: posts 1–20; `S121` page 2: post 21); both match live origin byte-for-byte. |
| `S122` | Delving Bitcoin topic #3128, *"Handling PQ signatures on the stack"* | **17 posts** (`9149`–`9595`, `2026-11-27T00:01:03Z` to `2026-12-08T13:44:26Z`). Linked from Delving #3288 post #21 (`S121`) and summarized in Optech #434 (`S07`, `C33`). | **Verified fact** (`C269`). Pinned as Wayback `id_` capture `20261209062413` of `3128.md` (matches live origin and CDX digest). |
| `S01` | `bip-0360.mediawiki` (BIP 360, P2MR) | Version `0.12.1`, Draft, commit `c597d68e` (`2026-12-04`). Includes depth-zero shortcut (`m = 0` succeeds immediately, line 252). | **Verified fact (pinned text)** (`C01`–`C04`, `C266`). Retained as historical baseline. |
| `S65` | `bip-0360.mediawiki` (`bitcoin/bips` PR #2388) | Version `0.13.0`, Draft, **merged** `2026-12-09T15:20:18Z` (`c1adae92`). Removes depth-zero shortcut; executes depth-zero leaf under BIP 342 (line 239). | **Verified fact (pinned text)** (`C205`, `C240`–`C242`, `C266`). Draft BIP, not activated consensus. |
| `S64` | `bip-p2mr-mldsa65.md` (`bitcoin/bips` PR #2398) | Open draft at head `65722eaf` (`2026-12-09`); assigns P2MR leaf version `0xc4` to ML-DSA-65 and requires Merkle depth ≥ 1 citing the S01 `m = 0` rule. | **Verified fact (attribution)** (`C204`). Unmerged draft; its `m = 0` premise no longer matches `S65`. |
| `S66` | `bip-0362.md` (`bitcoin/bips` PR #2294) | Open draft `0.8.1` at head `89b9ef8e` (`2026-12-09`); P2MR exposure classification assumes S01's depth-zero anyone-can-spend rule. | **Verified fact (attribution)** (`C206`). Unmerged draft; its `m = 0` premise no longer matches `S65`. |
| `S100`–`S101` | `bip-0341.mediawiki` and `bip-0342.mediawiki` | Commit `c1adae92` (last touched `24e96e87`). Governs leaf versions, annex, `OP_SUCCESSx`, `OP_CHECKSIG*`, unknown public key types, and the 520-byte stack limit. | **Verified fact (pinned text)** (`C241`, `C266`–`C267`, `C270`). |
| `S68` | ePrint `2026/2194` (PDF, 27 pp.) | Dated `2026-09-23` (Wayback capture `20260928162400`). Black-box impossibility for distributed threshold signing of standard hash-based signatures. | **Verified fact (attribution only)** (`C208`, `C271`). Proofs not read or checked here. |

In prose below, forum posts are cited neutrally by topic and post number / ID (e.g., `Delving #3288 post #1 / id 9417`) rather than individual names or handles.

---

## 2. Design options as stated by their proponents

Delving #3288 (`S120`–`S121`) examines how two design choices interact in a new post-quantum-capable output type: (1) whether signatures are pure PQC, mandatory hybrid (ECC+PQC), or wallet-selected hybrid; and (2) what consensus semantics apply if ECC spending is later disabled within that new output type. All options below are **discussion proposals, not specifications or adopted consensus**.

### Option A — Strawman: single shared leaf (`0xc0`) with narrow ECC disabling

- **Proponent formulation (`S120`, post #1 / id `9417`):**
  - *Verified fact (attribution):* A new output type (P2MR or P2TRv2) reuses leaf version `0xc0` and adds a new opcode `OP_CHECKSHRINCS` (or dispatches by public-key prefix inside `OP_CHECKSIG*`). Under *narrow ECC disabling* (scoped to the new output type, triggered by a tripwire, miner lockdown, or soft fork), any execution of ECC `OP_CHECKSIG*` becomes consensus-invalid; only `OP_CHECKSHRINCS`-based spending remains valid (`C261`).
- **Stated failure cases:**
  - *Verified fact (attribution) / Conditional consequence:* A "manual hybrid" AND script of the form `<ECC_pubkey> OP_CHECKSIGVERIFY <SHRINCS_pubkey> OP_CHECKSHRINCS` fails immediately upon executing `OP_CHECKSIGVERIFY` once ECC is disabled, potentially burning the funds even though the script required a valid PQC signature (`S120` post #1; `C261`). Under these semantics, manual ECC+PQC hybridization is unusable across a disable event.
  - *Verified fact (pinned text):* Independently of ECC disabling, reusing unmodified leaf `0xc0` with unknown public key types hits BIP 342's 520-byte initial-stack limit before execution unless an `OP_SUCCESSx` opcode or off-stack/chunked encoding is used (`C241`, `C267`; see §5–§6).
- **Hypotheses and open questions:**
  - *Hypothesis (`S120` post #1):* Accidental manual-hybrid scripts in a shared leaf would be undertested before an ECC-disable event, turning user/wallet errors into permanent coin loss.
  - *Open question:* Whether wallet tooling and descriptors alone would prevent such scripts without leaf-level separation (`S121` post #21 argues BIP documentation suffices when tripwire use is opt-in per key).

### Option B — Weakened disabling rule ("run then fail" and counting variants)

- **Proponent formulation (`S120`, post #1 / id `9417`):**
  - *Verified fact (attribution):* Instead of failing on the first ECC signature check, run the script to completion; fail only if at least one ECC signature was verified and **zero** PQC (`OP_CHECKSHRINCS`) signatures were verified. A further generalization mentioned in post #1 would count verified signatures of both kinds and require `#PQC >= #ECC` (`C262`).
- **Stated failure cases:**
  - *Verified fact (attribution):* The basic rule rescues the 1-of-1 manual hybrid AND script and (per post #15 / id `9589`) supports a `k`-of-`n` ECC + 1-of-1 shared PQC toy construction (`C262`). However, in a 2-of-3 policy where one signer is ECC-only and two signers are manually hybridized, post-disabling execution still allows the ECC-only signer plus one hybridized signer to spend (because one PQC signature was verified alongside ECC signatures), violating the intended removal of ECC-only authorization (`S120` post #1).
  - *Hypothesis (`S120` post #1):* Increasingly complex counting or graph-equivalence rules still miss policy edge cases and push fragile "intent inference" into consensus validation.
- **Open questions:**
  - *Open question:* Whether any simple policy-level invariant can cover arbitrary miniscript/tapscript boolean combinations without introducing consensus-level semantic bugs.

### Option C — Separate leaf types (two-world ECC / PQC split, opening proposal)

- **Proponent formulation (`S120`, post #1 / id `9417`; `C203`):**
  - *Verified fact (attribution):* Partition script leaves into distinct leaf versions:
    1. **ECC-world leaf:** All signature opcodes are ECC-only. Subject to a tripwire and expected future disabling if ECC is broken.
    2. **PQC-world leaf:** Unconditional / unencumbered emergency leaf. Signature opcodes dispatch per public key (via prefix byte or key length) between **pure SHRINCS** and a **sequentially combined SHRINCS+ECC hybrid** (sign `msg` with ECC, then sign `msg || ECC_sig` with PQC, concatenate). Every output is *expected* to include at least one PQC-world leaf.
  - *Verified fact (attribution):* Post #1 generalizes this to future schemes: high-confidence / minimal-assumption schemes join the unconditional emergency leaf, whereas each scheme introducing new computational assumptions receives its own separate disableable leaf version with a dedicated tripwire.
- **Stated failure cases and objections in the thread (`S120`–`S121`):**
  - *Verified fact (pinned text / attribution):* **No Merkle-root enforcement of a PQC leaf (`S120` post #16 / id `9618`):** Because a P2MR output commits only to a 32-byte Merkle root (`S01`, `S65`), consensus cannot verify at output-creation time that a PQC-world leaf exists. A holder whose wallet had a bug and omitted the PQC leaf loses funds permanently if the ECC-world leaf is disabled (`C263`).
  - *Verified fact (attribution):* **Incompatibility with `k/n ECC + 1/n PQ` policies (`S120` posts #13 / id `9566` and #15 / id `9589`):** Because the PQC-world leaf disallows standalone ECC keys, a single-holder or multi-party policy combining an ECC `k`-of-`n` quorum with a single shared PQC key (avoiding `k` large PQ signatures and working around the absence of non-hardened HD derivation for hash-based keys, `C12`) cannot be expressed (`C263`).
  - *Verified fact (pinned text):* **Sequential combiner vs SHRINCS stateful retry safety (`S120` post #19 / id `9789`, corroborated by `S04(b)` line 1105):** SHRINCS removes randomization from stateful `PRF_msg_sf` so that retrying the *same* message under the same WOTS+C leaf produces an identical signature and does not enable forgery (`S04(b)` line 1105). Under the sequential combiner (`msg || ECC_sig`), if ECC signing is randomized (e.g., BIP 340 auxiliary randomness), each retry changes `ECC_sig` and therefore feeds a *second distinct message* to the same stateful WOTS+C leaf, enabling forgery (`C18`, `C263`). Deterministic ECC nonces (or signing `msg` independently in parallel rather than `msg || ECC_sig`) would be required to preserve same-message retry safety (*hypothesis / open question*).
  - *Hypothesis (`S120` post #1, #5, #6):* Optional hybridization exhibits potential negative correlation (developers most prone to PQC bugs may omit ECC hybridization) and mild moral hazard (relying on ECC may reduce PQC testing rigor); sequential combining loses non-malleability if a non-hash-based PQC scheme breaks before ECC (post #5 / id `9466`); an emergency leaf relying on a single primitive remains bounded by that primitive's weakest assumption (post #6 / id `9474`).
  - *Hypothesis (`S121` post #21 / id `9853`):* Diverging script leaf versions create technical debt, implementation bugs, and slower wallet adoption compared to keeping Script a strict superset.

### Option D — Thread variants and alternatives to the two-world split

Replies in Delving #3288 (`S120`–`S121`) propose four distinct structural modifications or alternatives (`C264`):

1. **Three-world leaf split for non-hash-based schemes (`S120` post #11 / id `9512`):** *Verified fact (attribution):* ECC-only (tripwire) + mandatory ECC+PQC hybrid + PQC-only (tripwire), proposed for schemes such as ML-DSA so a classical break of the PQC scheme before ECC fails can disable PQC-only leaves without losing ECC protection. *Stated tradeoff:* Larger tree/complexity; assumes a PQC tripwire is meaningful (post #17 / id `9621` notes random self-reducibility makes a prime-order ECC tripwire easier to generalize than a hash or non-self-reducible break).
2. **Permissive Q-leaf (`leaf E` + `leaf Q`, `S120` post #13 / id `9566`):** *Verified fact (attribution):* `leaf E` has no PQ opcodes and is subject to global tripwire disabling; `leaf Q` permits arbitrary combinations of ECC and PQ `CHECKSIG` opcodes, keeps ECC valid after tripwire (treated as weak), and relies on wallet/standardness rules rather than consensus to reject ECC-only scripts in `leaf Q`. *Stated benefit / failure case:* Restores `k/n ECC + 1/n PQ` policies, but if standardness is bypassed (e.g., direct miner submission), an ECC-only script placed in `leaf Q` would not be disabled.
3. **Opt-in tripwire via aliased ECC opcodes (`S120` post #9 / id `9496`) or per-key prefix/length versioning (`S121` post #21 / id `9853`):** *Verified fact (attribution):* Leave existing 32-byte x-only ECC keys / opcodes untouched (no tripwire), and introduce explicit opt-in disableable variants (either aliased opcodes or prefixed keys such as `0x00 || <32-byte ECC>` with tripwire, `0x01`/`0x02` for larger curves or PQC schemes, unassigned prefixes succeeding for future soft forks). *Stated failure case / open question:* Post #21 acknowledges that stack-element size limits (Delving #3128, `S122`) may still require a new leaf version (`0xc2`), and post #8 (`S120`) argues opt-in disabling leaves most users on non-disableable ECC indefinitely.
4. **No ECC disabling at all (`S120` posts #3, #16, #18, #20):** *Verified fact (attribution):* Add PQ signature opcodes (or a P2MR output with PQ support) without any consensus kill-switch or ECC-disabling expectation; wallets and holders decide when to migrate and stop using ECC paths. *Stated failure case (`S120` posts #4, #8, #10):* Users who shared ECC public keys (watch-only wallets, cosigners, third parties) or continue broadcasting ECC spends remain exposed to theft once ECC is broken, recreating the "freeze or steal" dilemma for newly created outputs.

---

## 3. Comparative evaluation against ADR 0002 criteria

The matrix below evaluates each design family across the five criteria required by issue #24 and [ADR 0002](../docs/decisions/0002-verification-first.md). Entries distinguish **verified facts** from **hypotheses** and **open questions**.

| Option | Manual hybrids (ECC+PQC) | Multisig policies (incl. `S68` / ePrint 2026/2194) | Wallet recovery | Full-node verification cost on ordinary hardware | Holder's ability to spend alone (self-custody) |
|---|---|---|---|---|---|
| **A. Strawman (`0xc0` + narrow ECC disable)** | **Broken after disable** (*verified attribution*, `C261`): `<ECC> CHECKSIGVERIFY <PQ> CHECKPQ` fails immediately, risking fund burn. | Explicit `m`-of-`n` PQ-only scripts survive; any mixed ECC+PQ multisig fails on ECC disable (*conditional*). `S68` threshold limit applies to hash-based `m`-of-`n` (`C271`). | High burn risk for pre-signed or backed-up manual-hybrid scripts after disable (*hypothesis*). Stateful SHRINCS rollback risk (`C18`, `C24`) unaffected. | Lowest interpreter rule delta for ECC disable, **but** raw PQ sigs still require lifting 520 B limit (`C241`) with DoS bounds (`S122`). | **Severely degraded** for misconfigured manual hybrids or outputs lacking a pure-PQ branch; disabling occurs without per-holder consent (*conditional*). |
| **B. "Run then fail" (and counting variants)** | **Works for 1-of-1 AND** (*verified attribution*, `C262`); fails to block ECC-only signers in mixed `2`-of-`3` policies. | Supports `k/n ECC + 1/n PQ` (`S120` post #15), partially mitigating `S68` size blowup if ECC retains partial security (*hypothesis*); mixed `2`-of-`3` leaks ECC-only spending (`C262`). | Retains recovery for 1-of-1 hybrids and `k/n ECC + 1/n PQ`, but complex consensus inference increases wallet/interpreter mismatch risk (*hypothesis*). | Adds stateful execution-tracking counters in the script interpreter; same PQ witness weight and stack-limit DoS questions (`C230`–`C231`, `S122`). | Reduces accidental burn of 1-of-1 hybrids relative to Option A, but still disables ECC-only paths without individual consent (*conditional*). |
| **C. Two-world separate leaves (`S120` post #1)** | **Replaced by per-key built-in sequential combiner** in PQC-world leaf; manual script hybrids disallowed across worlds (*verified attribution*). | **Blocks `k/n ECC + 1/n PQ`** (`C263`). Explicit `m`-of-`n` PQ multisig puts `m` PQ sigs on-chain if `S68` rules out practical threshold signing (`C271`); no non-hardened HD derivation (`C12`). | **Two sharp risks:** (1) faulty outputs lacking a PQC leaf burn on disable (`S120` post #16, `C263`); (2) sequential combiner (`msg \|\| ECC_sig`) breaks SHRINCS stateful retry safety if ECC sigs are randomized (`S120` post #19, `S04(b)` L1105, `C263`). | Extra Merkle tree depth adds 32 B per level to control blocks (`C03`), offset by omitting PQ keys from ECC-world leaves (*verified attribution*). Separate leaf version allows clean stack/DoS rules (`S122`). | Clear semantic separation for correctly constructed wallets, but holder funds are still subject to external disabling if the PQC leaf is missing or unrecoverable (*open question*). |
| **D1. Permissive `leaf Q` (`S120` post #13)** | Supports arbitrary manual ECC+PQC combinations in `leaf Q`; ECC remains checked post-tripwire (*verified attribution*). | **Preserves `k/n ECC + 1/n PQ`** (`S120` posts #13, #15), allowing ECC multisig quorum + single shared PQ key as a stopgap while `S68` threshold limits remain open (`C271`). | Avoids burning `k/n ECC + 1/n PQ` or manual hybrids after tripwire; faulty wallets using `leaf E` only still face burn on disable (*conditional*). | Similar to Option C, plus relay/standardness policy logic to discourage PQ-less `leaf Q` scripts (*hypothesis*). | Preserves more self-custody multisig patterns than Option C; `leaf E` remains subject to global disable (*conditional*). |
| **D2. Opt-in tripwire (aliases / prefixed keys, posts #9, #21)** | Supported if non-tripwire ECC key is combined with PQ key; BIP docs warn against tripwire-ECC + PQ (*verified attribution*, `S121`). | Fully flexible for `k/n ECC + 1/n PQ` and pure PQ multisig; `S68` witness-weight impact on pure hash-based multisig unchanged (`C271`). | Holders who opt out of tripwire cannot have funds burned by a disable trigger; those who opt in face the same faulty-wallet risk as Option C (*conditional*). | Avoids diverging script versions if feasible, **but** `0xc0` unknown pubkey types cannot carry >520 B sigs on the initial stack without a new leaf or `OP_SUCCESSx` (`C267`). | **Maximizes per-holder choice** on disable exposure (`S120` post #9, `S121` post #21), at the cost of leaving non-tripwire ECC outputs open to theft if ECC breaks (*open question*). |
| **D3. No ECC disabling (posts #3, #16, #18, #20)** | Arbitrary manual hybrids work permanently without consensus-triggered burn (*verified attribution*). | Arbitrary ECC, PQ, and `k/n ECC + 1/n PQ` multisig; `S68` threshold impossibility still governs pure hash-based multisig compactness (`C271`). | **No consensus-induced fund burn**; post #16 argues recovery odds remain higher under weakened cryptography than hard disabling (*hypothesis*). | Simplest consensus surface (no tripwire or disabling state machine); PQ witness size and stack DoS bounds still required (`C230`–`C231`, `S122`). | Preserves unilateral spending and avoids any disabling oracle or governance trigger, but exposes holders with leaked ECC keys or slow migration to theft if ECC breaks (*open question*). |

### Specific note on ePrint 2026/2194 (`S68` / `C208`) for multisig and self-custody

- **Verified fact (attribution, `C208`):** `S68` (pp. 1, 5) states that fully distributed threshold signing protocols for standard hash-based signatures (XMSS, SLH-DSA) must, beyond a threshold number of signers, use the circuit representation of the underlying hash function rather than treating the hash as a black box, and that W-OTS+ does not permit even two-party black-box threshold signing without an unacceptable loss of concrete security. Non-black-box protocols (e.g., MPC or zero-knowledge proofs over the hash circuit) are explicitly *not* ruled out (`S68` p. 5).
- **Relevance to leaf-type design and self-custody (`C271`):** Under BIP 340 Schnorr, interactive key aggregation (MuSig) and threshold signatures allow `m`-of-`n` multisig to appear on-chain as a single 32-byte key and 64-byte signature (`S101` footnote lines 79–80), keeping witness weight low and preserving fungibility. If hash-based threshold signing proves impractical on ordinary signing hardware (including air-gapped or hardware signers), self-custodial `m`-of-`n` multisig with SLH-DSA or SHRINCS would either:
  1. Place `m` separate PQ signatures on-chain via `OP_CHECKSIGADD` or per-quorum leaves — multiplying witness bytes (`m × 7,856 B` for SLH-DSA-128s, `m × 5,777 B` for stateless SHRINCS, or `m × ≥548 B` for stateful SHRINCS) and raising fee and full-node verification costs (`C230`–`C232`); or
  2. Use asymmetric constructions such as `k/n ECC + 1/n PQ` (explicitly motivated in `S120` posts #13 and #15 for geographically split self-custody and watch-only compatibility given `C12`'s lack of non-hardened HD derivation), which Options A and C disallow.
- **Explicit non-conclusion:** `S68`'s proofs have not been read in full or checked by this project, and non-black-box threshold protocols for hash-based signatures have not been evaluated. **No conclusion is drawn here** on the long-term feasibility of hash-based threshold multisig or on whether asymmetric ECC+PQ multisig should be supported.

### Verification cost on ordinary hardware (grounded figures, no unverified benchmarks)

- **Verified local baseline (`C230`–`C231`):** R04 measured 11 warm `slhdsa-c` verification calls on one laptop CPU (`i7-10875H`): median **0.490 ms** for SLH-DSA-SHA2-128s (7,897-byte illustrative depth-zero witness; witness-only block ceiling 506 inputs → ~0.248 s serial) and **1.656 ms** for SLH-DSA-SHA2-128f (17,129-byte witness; ceiling 233 inputs → ~0.386 s serial). These are single-machine warm projections, not full-node worst-case block measurements (`C231`–`C232`).
- **Unverified external figures (`C16`, `C21`, `C34`):** SHRINCS draft (`S04`) claims 48-byte public keys, ≥548-byte stateful / 5,777-byte stateless signatures, and worst-case 2,792 SHA-256 compressions per verification; none of these have been reproduced by this project (`unknown`, scheduled for R05/R06).
- **Interpreter DoS surface (`S122`):** Across all leaf options, admitting >520-byte signatures onto the Script stack introduces CPU amplification vectors (such as `OP_DUP` followed by `OP_RIPEMD160`, or repeated byte-scanning via `OP_IFDUP`/`OP_VERIFY`/`OP_EQUAL`) unless constrained by opcode blacklisting, compute accounting (BIP 440 varops), or stack isolation (see §6).

---

## 4. Neutral table of arguments for and against a subjective ECC-disabling trigger

Delving #3288 posts #7 (`9490`) and #8 (`9493`) identify three candidate mechanisms for disabling ECC in a new output type: (1) an **objective cryptographic tripwire** (an on-chain ECDLP proof), (2) **miner lockdown** (hashrate signalling), and (3) an **ecosystem soft fork** ("economic majority"). Posts #3, #7, #8, #12, and #14 largely agree that an adversarial CRQC has little incentive to trigger an uncompensated cryptographic tripwire (post #12 notes a funded rotating bounty/canary as an attempted incentive), so practical disabling would likely rely on a **subjective trigger** (route 2 or 3).

Per [ADR 0002](../docs/decisions/0002-verification-first.md) and the [charter](../docs/CHARTER.md), whether disabling/freezing without per-holder consent is ever acceptable remains an **open question** (`C180`, `C233`, `C265`). Both sides are documented below from pinned sources without taking a position.

| Position | Sourced argument | Primary source(s) | Classification |
|---|---|---|---|
| **For expected / subjective ECC disabling (scoped to new outputs)** | Removes as many migrated coins as possible from the "freeze or steal" dilemma; without expected disabling, efficiency and UX incentives keep almost everyone on ECC permanently. | `S120` post #8 (`9493`) | Hypothesis / design premise |
| **For** | Codifying a tripwire and disabling expectation from day one sets explicit user expectations (every output should carry a PQC emergency branch), so disabling ECC in the new output type before an on-chain proof is not perceived as confiscation (distinct from freezing legacy outputs). | `S120` post #4 (`9449`), post #8 (`9493`), post #10 (`9508`) | Hypothesis / normative argument |
| **For** | Protects users who shared ECC public keys (watch-only wallets, multisig cosigners, third parties) or who would continue broadcasting vulnerable ECC spends after a break despite having a PQC branch available. | `S120` post #4 (`9449`), post #10 (`9508`) | Hypothesis |
| **For (broader legacy context, distinct scope)** | Draft BIP 361 argues in the broader legacy-output context that preventing quantum theft avoids redistributing coins to the earliest CRQC holders; however, it notes rescue coverage remains uncertain and P2PK has no known rescue mechanism. | `S02` lines 44–54, 116–138, 179 (`C82`, `C84`) | Conditional / disputed (`C06`, `C35`) |
| **Against subjective ECC disabling** | Forces developers and node maintainers into an oracle/coordinator role; acting too fast, too slowly, or too conservatively creates severe social, political, and external pressure and paints software maintainers as an authoritative regime. | `S120` post #3 (`9440`), post #7 (`9490`) | Hypothesis / governance risk |
| **Against** | Discretion violates Bitcoin's "replace trust with cryptographic verification" principle; the primary goal is preserving holders' ability to keep and spend coins without external actors taking or disabling them against their will. If disabling exists at all, only an objective cryptographic proof (tripwire/canary) avoids human discretion. | `S120` post #14 (`9580`) | Normative principle / design premise |
| **Against** | A Merkle root cannot enforce inclusion of a PQC leaf; a user who migrated using a buggy wallet that omitted the PQC leaf suffers permanent fund burn when ECC is disabled. Recovery odds may be higher under weakened/broken cryptography than under hard consensus disabling. | `S120` post #16 (`9618`) | Verified structural fact (Merkle root) + hypothesis (recovery odds) |
| **Against** | ECC may break only at high economic cost (remaining cryptoeconomically secure below a value threshold); users and applications should opt in to disabling (via aliased opcodes or per-key tripwire flags) or make their own risk decisions rather than facing a mandatory global kill-switch. | `S120` post #9 (`9496`), post #18 (`9714`), post #20 (`9801`); `S121` post #21 (`9853`) | Hypothesis / self-custody argument |
| **Against** | Even a separate disabling soft fork faces an "uncanny timing" problem (activating too late allows sweeping; activating too early burns non-migrated/misconfigured funds), and an unincentivized tripwire relies on cooperative CRQCs. | `S120` post #12 (`9539`) | Hypothesis |
| **Against (broader legacy context, distinct scope)** | Prior discussions note that cutoffs or auctions without holder consent constitute confiscation and break coins locked by timelocks extending beyond the cutoff or held by offline holders who cannot migrate in time. | `S41` lines 43–88 (`C180`, `C233`); `S07` lines 242–262 (`C83`, secondary) | Open question (`C180`, `C233`) |

---

## 5. Interaction with P2MR leaf rules: S01 (0.12.1) vs S65 (0.13.0) and C241

### 5.1 What changed between S01 and S65

BIP 360 defines P2MR as SegWit version 2 with a 32-byte script-tree Merkle root (`OP_2 OP_PUSHBYTES_32 <hash>`), omitting Taproot's key-path spend (`S01`, `S65`). On `2026-12-09T15:20:18Z`, `bitcoin/bips` PR #2388 was merged into `master` (`c1adae92`), updating BIP 360 from version `0.12.1` (`S01`) to version `0.13.0` (`S65`) (`C205`, `C266`).

| Rule / aspect | S01 — BIP 360 `0.12.1` (`c597d68e`) | S65 — BIP 360 `0.13.0` (`c1adae92`, merged) | Impact on leaf-type separation & PQ integration |
|---|---|---|---|
| Control block & leaf version | Length `1 + 32·m` (`0 ≤ m ≤ 128`); `v = c[0] & 0xfe`; parity bit forced to `1` (`S01` lines 242–243). | Identical (`S65` lines 229–230). | **Unchanged (`verified (pinned text)`):** 7-bit even leaf-version space is identical to BIP 341 (`S100` line 70: 40 recommended even values, `0xc0`–`0xfe` plus `0x66, 0x7e, 0x80, 0x84, 0x96, 0x98, 0xba, 0xbc, 0xbe`, excluding `0x50`). |
| Depth-zero (`m = 0`) spending | **Line 252:** *"If `m = 0`, succeed immediately."* Single-leaf trees were consensus anyone-can-spend to discourage depth-0 trees. | **Removed (`S65` line 239, rationale line 169, changelog line 402).** Single-leaf Merkle root is `hash_TapLeaf(...)` and its script executes normally under BIP 342; policy/relay may still discourage depth-0 spends. | **Changed (`verified (pinned text)`):** Single-leaf PQ-only outputs are now consensus-enforced rather than anyone-can-spend. Unmerged drafts `S64` (PR #2398, `C204`) and `S66` (PR #2294, `C206`) still rely on S01's `m = 0` rule at their pinned heads. |
| Future leaf versions (`v ≠ 0xc0`) | **Line 253:** Execution follows BIP 342; *"This implies that for the future leaf versions (non-`0xC0`) the execution must succeed."* | **Line 239:** Identical rule for non-`0xc0` leaf versions. | **Unchanged (`verified (pinned text)`):** P2MR already provides the soft-fork hook required for separate ECC (`0xc0`) and PQC (e.g., `0xc2`, `0xc4`, ...) leaf versions — at any depth `m ≥ 0` under `S65`. |
| Optional annex (`0x50`) | Removed if ≥ 3 witness elements and last starts with `0x50`; covered by signature (`S01` line 239). | Identical (`S65` lines 225–226, 249). | **Unchanged (`verified (pinned text)`):** Annex bypasses initial-stack checks (`S101` line 63) but is committed inside `TapSighash` (`S100` line 123; `C270`). |
| `OP_SUCCESSx` upgrade path | Cited in Rationale line 169 as critical for future PQ `OP_CHECKSIG` integration. | Identical rationale at line 167. | **Unchanged (`verified (pinned text)`):** Available in leaf `0xc0` via BIP 342 (`S101` lines 57–63). |

### 5.2 Integration of finding C241 (`verified (pinned text)`, not executed)

In [PR #31](https://github.com/Jayvy2002/bitcoin-quantum-resilience/pull/31), re-verification of the R04 depth-zero SLH-DSA witness fixture (`C103`: 7,897 bytes for SHA2-128s, 17,129 bytes for SHA2-128f) against BIP 360 `0.13.0` (`S65`) established two linked results:

1. **Byte count unchanged (`C240`, `verified`):** The serialized witness lengths remain 7,897 and 17,129 bytes under `S65` (serialization size only; +2 bytes with transaction marker and flag).
2. **Depth-zero script execution blocks raw SLH-DSA signatures (`C241`, `verified (pinned text)` — NOT executed):**
   - Under `S01` (`0.12.1`), a depth-zero (`m = 0`) spend succeeded immediately at line 252 after matching the Merkle commitment, never reaching BIP 342 script rules.
   - Under `S65` (`0.13.0`, line 239), a depth-zero leaf with control byte `0xc1` (leaf version `0xc0`) **executes under BIP 342 (`S101`)**. Step 3 of BIP 342 (`S101` line 63, resource limit line 132) rejects any initial stack element exceeding **520 bytes**. Both raw SLH-DSA signatures (`7,856` bytes for SHA2-128s and `17,088` bytes for SHA2-128f, `C100`) and SHRINCS signatures (minimum `548` bytes stateful, `5,777` bytes stateless, `S04(b)` line 420 / `C16` / `C34`) exceed 520 bytes and fail step 3.
   - Independently of the 520-byte limit, BIP 342 `OP_CHECKSIG` (`0xac`) with a 32-byte key accepts only 64- or 65-byte BIP 340 Schnorr signatures (`S100` lines 142–144; `S101` lines 92–93, 114–118).
   - **Qualification (per PR #31 review note):** `C241` is **`verified (pinned text)`** — a textual and arithmetic check of pinned BIP 360, BIP 341, and BIP 342 rules. **No script, signature, or transaction was executed in a Bitcoin Core interpreter or on regtest.** Execution verification belongs to R10.

---

## 6. Design consequences for SLH-DSA and SHRINCS in P2MR

Because **every** pinned hash-based signature candidate exceeds BIP 342's 520-byte stack-element cap (`C268`), integrating SLH-DSA or SHRINCS into P2MR requires choosing both a **consensus activation hook** and a **large-signature encoding / resource-limit model**. None of the mechanisms below is selected or adopted.

### 6.1 Signature size arithmetic against candidate limits (`verified`, `C268`)

| Candidate (pinned source) | Public key | Signature size | Exceeds 520 B (`S101` L132)? | Fits 6,000 B / 6,144 B cap (`S07` / `S122` post #1)? | 520 B chunks needed (`ceil(sig/520)`) | Extra CompactSize prefix bytes vs 1 item* |
|---|---:|---:|:---:|:---:|---:|---:|
| SHRINCS stateful min (`S04(b)` L420, `C16`) | 48 B | 548 B | Yes | Yes | 2 | +1 B |
| SP 800-230 ipd SLH-DSA-*-128-24 (`S36` Table 1, `C66`, draft) | 32 B | 3,856 B | Yes | Yes | 8 | +19 B |
| SHRINCS stateless (`S04(a)`, `C16`, `C34`) | 48 B | 5,777 B | Yes | Yes | 12 | +31 B |
| FIPS 205 SLH-DSA-SHA2-128s (`S08` Table 2, `C36`, `C100`) | 32 B | 7,856 B | Yes | **No** | 16 | +43 B |
| FIPS 205 SLH-DSA-SHA2-128f (`S08` Table 2, `C73`, `C100`) | 32 B | 17,088 B | Yes | **No** | 33 | +96 B |

*\*Assumes total witness item count remains below 253 (so the witness count prefix stays 1 byte). `S36` is an Initial Public Draft with a strict `2^24`-signature-per-key limit (`C67`, `C79`). Note that a 6 kB stack-element cap (discussed in `S07` / `S122` post #1 for SHRINCS) would **not** accommodate standard FIPS 205 SLH-DSA-128s or 128f.*

### 6.2 Consensus integration mechanisms and tradeoffs

#### Mechanism 1 — New P2MR leaf version (non-`0xc0`, e.g., `0xc2` or dedicated PQC leaf)

- **Verified fact (pinned text):** Both BIP 360 `S01` (line 253) and `S65` (line 239) make non-`0xc0` leaf versions succeed unconditionally, matching BIP 341 (`S100` line 81). A soft fork can assign a new even leaf version (40 recommended slots, `S100` line 70) with custom stack-element size limits, signature opcodes, and resource accounting (`C266`).
- **Resource-limit sub-options surveyed in Delving #3128 (`S122`, `C269`):**
  - *Opcode blacklisting / whitelisting on >520 B items (`S122` posts #1, #7, #8, #13):* Allow >520 B witness items to enter the stack, forbid duplication/scanning opcodes (`OP_DUP`, `2DUP`, `3DUP`, `OVER`, `2OVER`, `TUCK`, `PICK`, `IFDUP`) on >520 B items, and ensure any opcode reading content consumes it (or allow `OP_SIZE` and O(1) pointer moves like `SWAP`/`ROT`/`TOALTSTACK`). *Hypothesis:* Simple short-term DoS mitigation; preserves `OP_SIZE` checks (e.g., enforcing stateful vs stateless SHRINCS paths, post #3), but blocks `DUP + SHA256 + EQUALVERIFY` patterns unless pubkeys are passed as hashes (post #13).
  - *Compute/memory accounting via BIP 440 varops (`S122` posts #1, #2, #4, #7):* Introduce leaf `0xc2` with a per-operation compute/memory budget instead of ad-hoc limits. *Hypothesis:* Principled long-term solution preserving Script expressiveness, at the cost of a much larger consensus and vetting surface.
  - *Implementation-level optimizations alone (`S122` posts #1, #2, #5, #7):* Reference-counted stack items, hash caches, truthiness caching. *Critique (`S122` posts #2, #7):* Useful engineering, but relying on non-consensus optimizations as a safety boundary risks unpatchable DoS regressions if any opcode path is missed.
- **Interaction with leaf-type separation:** Naturally hosts either a dedicated PQC-world leaf (Option C), a permissive Q-leaf (Option D1), or a general upgraded tapscript superset (Option D2/D3).
- **Open question:** What exact maximum element size (e.g., 6 kB for SHRINCS vs ≥8 kB for SLH-DSA-128s vs ≥18 kB for SLH-DSA-128f) and sigop/varops weight formula bound worst-case verification time on ordinary hardware?

#### Mechanism 2 — `OP_SUCCESSx` inside leaf version `0xc0`

- **Verified fact (pinned text, `C267`):** BIP 342 (`S101`) specifies that tapscript decoding for `OP_SUCCESSx` (step 2, lines 56–61) runs **before** the initial-stack resource-limit check (step 3, line 63). Footnote line 59 explicitly notes: *"Since `OP_SUCCESSx` precedes size check of initial stack and push opcodes, an `OP_SUCCESSx`-derived opcode requiring stack elements bigger than 520 bytes may uplift the limit in a softfork."* BIP 360 (`S65` line 167) likewise highlights `OP_SUCCESSx` as a key advantage of P2MR over P2WSH.
- **Contrast with unknown public key types in `0xc0` (`verified (pinned text)`, `C267`):** BIP 342 (`S101` line 94) defines non-zero, non-32-byte keys in existing `OP_CHECKSIG*` as soft-fork-upgradable *unknown public key types*. However, because a script using only existing `OP_CHECKSIG*` contains **no `OP_SUCCESSx`**, step 3 (line 63) still rejects any initial stack element >520 bytes. Consequently, per-key prefix/length dispatch on unmodified `0xc0` `OP_CHECKSIG*` (Option D2, `S121` post #21) **cannot** accept raw SLH-DSA or SHRINCS signatures on the initial stack without also using a new leaf version, an `OP_SUCCESSx` prefix/opcode, chunking, or an off-stack carrier (post #21 itself flags `S122` and a possible `0xc2` leaf as an open technical detail).
- **Design consequences / hypotheses:**
  - *Hypothesis:* Deploying `OP_CHECKSHRINCS` or `OP_CHECKSLHDSA` via `OP_SUCCESSx` in `0xc0` avoids defining a new leaf version and can scope the lifted stack limit solely to scripts containing that opcode, **but** still requires the same DoS rules (blacklisting, varops, or isolation) for all other opcodes in that script.
  - *Hypothesis:* Keeping ECC and PQ opcodes in the same `0xc0` leaf re-introduces the exact ECC-disabling interaction problems of Options A and B if ECC disabling is later pursued (`S120` post #1).
- **Open question:** Does changing `0xc0` stack limits conditionally on the presence of an `OP_SUCCESSx` opcode complicate static script analysis and wallet descriptors more than a clean leaf version?

#### Mechanism 3 — Off-stack witness, isolated signature stack, or annex / transaction extension

- **Isolated signature stack (`S122` posts #1, #2, #7, #9; `C269`):**
  - *Verified fact (attribution):* Signatures are placed in a separate signature stack popped exclusively by signature-checking opcodes; general Script opcodes cannot duplicate, hash, or scan them.
  - *Hypothesis:* Eliminates interpreter-level DoS from large stack elements and creates a clean boundary if a future consensus change introduces a distinct witness discount for PQ signatures (`S122` posts #2, #7). Tradeoff: removes Script introspection over signatures (e.g., `OP_SIZE` to distinguish stateful vs stateless SHRINCS, `S122` post #3) unless gated copy opcodes are added later.
- **Taproot/P2MR annex (`0x50` prefix) — sighash circularity constraint (`verified (pinned text)`, `C270`):**
  - In BIP 341 (`S100` lines 63, 122–123) and BIP 360 (`S65` lines 226, 249), the annex is removed from the witness stack before BIP 342's initial-stack limit check (`S101` line 63), so it is not constrained by the 520-byte initial-stack limit.
  - **However**, `TapSighash` commits to the entire annex via `sha_annex = SHA256(compact_size(len(annex)) || annex)` (`S100` line 123; `S65` line 249). Placing a signature inside the annex under unmodified TapSighash is therefore circular (the signature would be hashed into the message it signs) and would require redefining sighash rules for the signature-bearing leaf/opcode (`C270`).
- **New transaction-level extension field (`S122` post #3, referencing unpinned Delving #2702):**
  - *Open question:* Moving PQ signatures into a new transaction-level extension field (or a new transaction version) could also interact with relay/policy limits — for instance, `S122` post #15 notes that BIP 431 TRUC unconfirmed-descendant transactions are capped at 1,000 vB, which a single SLH-DSA or stateless SHRINCS witness can exceed (`7,897 WU ≈ 1,975 vB` for witness alone; `5,777 WU ≈ 1,445 vB`).

#### Mechanism 4 — Chunking across ≤520-byte stack items

- **Verified fact (attribution & arithmetic, `C268`–`C269`):** Keeps the 520-byte limit intact; a new opcode (still requiring `OP_SUCCESSx` or a new leaf version, since `OP_CHECKSIG` pops only two elements) pops `ceil(len/520)` stack elements and concatenates them (2 chunks for 548 B stateful SHRINCS, 12 for 5,777 B stateless SHRINCS, 16 for 7,856 B SLH-DSA-128s, 33 for 17,088 B SLH-DSA-128f).
- **Stated drawbacks (`S122` posts #1, #2, #7, #9):** Requires consensus-enforced canonical chunk boundaries and concatenation order to prevent witness malleability; burdens wallets, PSBT parsers, and scripts with stack juggling; consumes multiple slots of the 1,000-element stack+altstack limit (`S101` line 131 — e.g., 33 slots per SLH-DSA-128f signature, constraining multisig); adds 1–96 bytes of length-prefix overhead per signature (`C268`).
- **Status:** Broadly criticized by participants in `S122` (posts #2, #7, #9), retained here as a documented baseline option without selecting or rejecting it.

---

## 7. Limitations, unresolved items, and open questions

### Limitations

1. **Text and discussion analysis only:** Every normative claim (`C241`, `C266`–`C268`, `C270`) is derived from reading pinned text and arithmetic. Nothing was compiled, executed in a script interpreter, or tested on regtest.
2. **Moving drafts and active discussions:** BIP 360 (`S65`), BIP 362 (`S66`), PR #2398 (`S64`), SP 800-230 ipd (`S36`), SHRINCS (`S04(b)`), and Delving threads #3288 (`S120`–`S121`) and #3128 (`S122`) are all draft or discussion documents and may change after `2026-12-10`.
3. **Unpinned secondary references:** Several items linked inside `S120`–`S122` remain unpinned and unchecked (`UW-6`–`UW-10` in [SOURCES.md](SOURCES.md)): `pqc-workgroup/CHECKSIGMUX`, `shrincs-bip` PR #76, `bitcoin/bitcoin` PR #36721, BIP 440/441, BIP 431, ePrint 2025/1844 (hybrid combiners / birds-of-prey), Delving #2702 / #2749 / #3139, and external essays/social posts. No claim in this report relies on their unpinned content as verified fact.
4. **Unchecked proofs:** `S68` (ePrint 2026/2194) is cited strictly at attribution level (`C208`); its proofs were not audited.
5. **No independent human expert review:** Produced by an AI research agent; independent review by a different provider/model family is required for repository merging, and independent human expert review remains mandatory before any security claim or upstream proposal ([security gates](../security/README.md)).

### Open questions carried forward to R08 / R09 / R10

- **ECC disabling:** Should any future PQ output type include consensus-level ECC disabling at all (objective tripwire, subjective trigger, opt-in per key, or none)? How does each choice affect unmigrated or misconfigured holders (`C180`, `C233`, `C265`)?
- **Hybrid combiners and stateful signers:** If ECC+SHRINCS hybridization is offered, how can a combiner preserve SHRINCS same-message retry safety (`S04(b)` line 1105, `S120` post #19) without breaking wallet state invariants (R07)?
- **Multisig and self-custody under `S68`:** After auditing ePrint 2026/2194 (`S68`), what non-black-box threshold options (if any) are practical on ordinary/hardware signers, and what is the full-node weight and fee impact of explicit `m`-of-`n` hash-based multisig vs asymmetric `k/n ECC + 1/n PQ` policies (`C271`)?
- **Stack limits and DoS bounds:** Which combination of leaf version, `OP_SUCCESSx`, opcode blacklisting, varops budget, or isolated signature stack gives provably bounded worst-case CPU and memory cost on ordinary hardware for both SHRINCS-sized (≤6 kB) and FIPS 205 SLH-DSA-sized (7.9–17.1 kB) witnesses (R09/R10)?
- **Relay and policy interactions:** How do large PQ witnesses interact with mempool policy limits such as BIP 431 TRUC's 1,000 vB descendant limit (`S122` post #15) and RBF/feerate pinning (`S122` post #17)?

**Explicit statement:** No design option, leaf architecture, disabling policy, encoding, or cryptographic primitive is selected by this report, and nothing in this report constitutes a security claim.
