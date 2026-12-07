# R02 — Threat-model review and aggregate security budgets

| Field | Value |
|---|---|
| Task | R02, issue #2 (roadmap: [ROADMAP](../docs/ROADMAP.md)); depends on R01 (done) |
| Author model | claude-sonnet-5-5 (AI research agent, one session) |
| Date | 2026-12-06 |
| Revision | Fix round 1 (2026-12-06), corrector claude-sonnet-5-5, answering the eight P2 findings of the independent review of `4939da6` (PR #19, review comment 7467091405). Changes: threshold values are now tagged **illustrative** (§0, §4); classical hash evaluations are counted in the proof-side budget (F5, B08); F3 is rewritten for adaptive key selection (B09); the B03 mesh rows are recomputed in the domain of S33 §2 (processors P ≥ T); the cross-unit machine multiplier of §5 is removed; RC04 and its worked example follow S36 §3; RC11 is restricted to paths that expose an EC key; two S03 transcriptions are corrected (§13.2 inequality direction, "factors up to 32"). |
| Revision | Fix round 2 (2026-12-07), corrector claude-sonnet-5-5, answering the two remaining P2 findings of the independent review of `3a7315a` (PR #19, review comment 7467505935). Changes: p·D/Ci is now a count of Grover **iterations**, converted to queries to the function (two per iteration) before it is added to Q_c (F5, B08, and the same unit in B05 and §4); F3 separates the success probability **with the observed indices fixed** from its averages (B09), and its quantum heuristic uses (2I+1)² instead of (I+1)²; neutral wording; new §6.2 on the criteria of ADR 0002. |
| Status | **Draft. Not independently reviewed.** The acceptance criterion "reviewed concrete security-budget report" is **not met** until an independent reviewer (other provider, other model family) and a human expert have checked it. No row of this report counts as reviewed under the [security gates](../security/README.md). |
| What this is not | Not a choice of security level (OPEN), not a choice of primitive, not a Q-day or hardware forecast, not a consensus or wallet recommendation, not a statement that any candidate is secure. |

## 0. Objective, constraints, conventions

**Objective.** Define the classical and quantum adversary models, the signing and hash-query budgets, the users, targets and time horizon; express budgets as explicit functions of users, keys, signatures per key, messages, time and hash queries; separate proof bounds from attacks; list assumptions, uncertainties and reject criteria. **Artifact:** this file, plus new sources S30–S36 in [SOURCES.md](../research/SOURCES.md) and new claims C40–C84 in [CLAIMS.md](../research/CLAIMS.md). **Constraints:** [AGENTS.md](../AGENTS.md); regtest-only, synthetic parameters only, no live chain or wallet data, no new cryptography, no consensus change. Sources S01–S08 are cited by ID and claim number and were **not** re-audited (R01 limits U1–U8 still apply). The pinned S03 and S08 PDFs were re-downloaded from their R01 archive URLs only to read further passages; their SHA-256 values equal the R01 records (`3c58f81a…`, `8ef34228…`). In fix round 1 the S03, S30, S33 and S36 PDFs were downloaded again from their pinned archive URLs (SHA-256 equal to the records in SOURCES.md: `3c58f81a…`, `80dcd11e…`, `7a1e6d8c…`, `62d092f7…`), and the passages named in the review (S03 pp. 31–32, S30 Thm 3 and Table 1, S33 §2 p. 6, S36 §3) were read on rendered page images.

**Evidence tags used in every number below.**

| Tag | Meaning |
|---|---|
| `[S##]` / `[C##]` | Value or statement read in a pinned source / claim row (location given in [CLAIMS.md](../research/CLAIMS.md)). |
| `[B##]` | Reproducible calculation in this report: formula, parameters, units, exact command, raw output. |
| `[D]` | Derived in this report from stated premises (argument given, **no source**). Needs expert check. |
| `PB` / `KA` | Proof bound (an upper bound on adversary success that a proof guarantees) / known attack or generic-attack estimate (a lower bound on what an attacker can do). They are never mixed in one column. |
| `ILL` | Illustrative calculation: a formula with every Θ constant set to 1 (except constants printed in the source) and the simplifications stated beside it. It shows orders of magnitude. It is **neither a PB nor a KA** and must not be used to accept or reject a parameter set. Converting an ILL value into a PB needs a derivation with the constants, the assumptions and the query budget of each game (UR02-3). |
| `AS` / `H` / `Q` | Assumption / hypothesis (not verified) / open question. "Unknown" is not a pass. |

**Reproduction.** Commands are written as `python3 -c '…'` (standard library only). On the Windows workstation used here `python3` is a Store stub, so the same arguments were run with `python` 3.13.3 (`python -I -c '…'`); outputs are byte-identical for the same interpreter family. Every output block below is the raw stdout of its command. Each output block was produced by running its command, and a second run of every command reproduced the block.

**Known extraction defect (N9).** The text of the pinned PDFs was read with `pdftotext`, which **drops superscripts and radical signs** in several places (S30 Table 1, S31 MAXDEPTH values, S33 Fig. 1.4, S36 "2^24"). Every exponent or radical used below was reconstructed from context and cross-checked arithmetically where possible (details in §8). A human must compare those places against the PDFs.

## 1. Review of `docs/THREAT_MODEL.md` (v0.1): gaps and proposed corrections

This section lists findings and proposed corrections. It does **not** rewrite the threat model; that is a follow-up change for the maintainers.

**Keep as is.** (a) Target security level is explicitly OPEN. (b) Hash assumptions are listed separately. (c) The non-assumptions (no Q-day date, Grover's ideal cost is not an engineering estimate). (d) The evidence rule and the ban on scanning real wallets. (e) "Distinguish a proof bound from a known attack."

| ID | Where | Finding (gap, ambiguity, implicit assumption) | Evidence | Proposed correction |
|---|---|---|---|---|
| F01 | Adversary table | T1–T3 and T8 are cryptanalytic adversaries with a resource tuple; T4–T7 and T9 are implementation, operational or consensus-level threats. They share one table and one "Required analysis" column, so only the first group can be budgeted. | This report §2–§3 budget T1–T3, T8 only. | Split into (a) cryptanalytic adversaries with a mandatory resource tuple and (b) system/operational threats with their own work items (R03, R07, R09–R13). |
| F02 | T2 vs T3 | T3 ("multi-target") is not tagged classical or quantum and overlaps T2 ("quantum attacker with public-key access"). Multi-target gain differs by model: factor T classically, about √T in the quantum oracle model, less under realistic communication [S33 Fig. 1.4, C60]. | [B03] | Define T3 as a modifier (number of keys K, targets T) applied to T1 and to T2, giving T1·K and T2·K. |
| F03 | Whole model | No resource tuple is defined. Depth, width, parallelism, memory and communication appear only as "required analysis" under T2. S03 §12.3 and S31 show that the conclusion depends on them (the 128-bit preimage needs about 2^28 machines at a 2^64 depth cap but one machine at 2^96) [C47, C48, C54, B02, B03]. | S03 p.29; S31 p.17 | Make the tuple (Q_c, p_c; D, p, W, R; ω; Y) a required field of every security claim (§2.4). |
| F04 | "Security definition" | "Bits of security" is never tied to a metric. S08 states that a single number such as 128 bits is not used [C72]. S31 prices category 1 at 2^143 classical gates and 2^170/MAXDEPTH quantum gates [C56]. S34 prices a SHA-256 Grover search in surface-code cycles [C62, C63]. | S08 p.44; S31 p.18; S34 p.1 | Require every level claim to name (metric, model): query count, serial depth with p machines, or time-area. A claim given only as a query count is rejected (RC01). |
| F05 | EUF-CMA | EUF-CMA is a **single-key** game. The model asks for bounds "as functions of users, keys…" but defines no multi-key winning condition. No pinned source gives a multi-key bound for a hash-based scheme (N12). | S30 Thm 3 is single-key [C40]. | Add a multi-key game: K public keys, signing queries per key s_i, the adversary wins with a fresh-message forgery under **any** key. Until a proof exists, report the hybrid loss factor K [B07-A, D]. |
| F06 | "Distinguish classical signing queries from quantum oracle access; justify" | The justification is requested but not given. | S31 §4.A.4: NIST is "primarily concerned with attacks that use classical (rather than quantum) queries to the signing oracle" and assumes at most 2^64 chosen messages [C55]. S30 Table 1 counts quantum queries to the hash and classical queries to the challenge oracle [C41]. | Adopt A-QC (§2.3) as the baseline, record "no quantum signing queries" as assumption A3 for expert confirmation, and separate **observed** signatures (public, chain-capacity limited) from **oracle** signatures (attacker-chosen messages from a device or an L2 flow). |
| F07 | T6 vs budget | A per-key signature limit s_max is a **safety assumption enforced by wallet policy**, not by cryptography, for few-time stateless schemes. The model does not link T6 to s_max. S36 §3 says the 2^24-limit sets "must not be used" if the limit cannot be guaranteed [C67]. S03 lists six legitimate reasons to sign more than once per key (fee bump, address reuse, published address, L2, static address, proof of control) [C74]. | S36 p.3; S03 p.33–34 | Make s_max an explicit tracked parameter with a named enforcement mechanism. Reject sets where the policy maximum exceeds the set's own design limit (2^24 for the S36 sets, 2^64 for the FIPS 205 sets) or the table in [B04] (RC04). |
| F08 | EUF-CMA vs state | The EUF-CMA game assumes the signer runs the algorithm correctly. State reuse by a stateful scheme (rollback, clone, concurrent signers) is outside the game, yet breaks security [C18, C24]. | S04 "Drawbacks" | Add an explicit state-fault game or declare it out of model and route it to R07 with a blocking gate (RC05). |
| F09 | "short and long exposure" | Used in T2, never defined. The short-exposure window ω is a random variable set by fees and congestion. The 600 s in [C05] is the nominal block interval, not a bound. A fixed window also hides RBF replacement (T6). | S02 Phase table [C05]; S01 [C01] | Define LE and SE by what is public and from when, and only for authorization paths that Shor can attack (§2.5). Carry ω as a distribution or a worst-case value, never as 600 s. |
| F10 | Time horizon | There is no horizon Y, no harvest model, and no representation of adversary growth. Observed signatures are public and only grow (`s_i` is monotone), and offline attacks can start at the first observation (harvest-now, forge-later). | S03 p.33 [C11] | Add Y and adversary **budget classes** instead of dates (§2.6): "class X is assumed unreachable during Y" is an assumption that the maintainers set, and bounds are reported for every class. |
| F11 | Hash assumption list | The list (preimage, second preimage, collision, PRF, domain separation, random oracle) omits the properties used in the SPHINCS+ proof: SM-TCR, SM-DSPR, SM-PRE, SM-UD, ITSR and PRF **per tweakable hash**, and the quantum-oracle (QROM) vs classical-oracle distinction. Three of them are conjectured or conditional in the source. | S30 Table 1, Thm 3 [C40, C41] | Require a per-scheme property table with status (proven, conjectured) and the oracle model for each row (RC08). |
| F12 | Multi-target | The model does not say that multi-target gain is removed only by key-specific public parameters and distinct position tweaks (S30 games allow one query per tweak). Output commitments are multi-target by construction (T = number of outputs). | S30 App. C p.30 [C44]; S03 p.6 [C53]; S33 [C58, C60] | Require every hash call inside a signature to carry a per-key public parameter and a position tweak. If not, budget with T (RC09). Commitments use T explicitly. |
| F13 | "Target security level OPEN" vs S03 | S03 argues level 1 is sufficient [C13], using the 2^28-machine figure at a 2^64 depth cap [C48]. That argument depends on the depth cap, which the model leaves open. The model should say S03's argument is an input to evaluate, not an adopted premise. | [B03]: n = 128 needs p = 1 at D = 2^96 | State that no depth cap is adopted; carry the three S31 caps as classes. |
| F14 | T8 | A shared hash weakness hits every consumer (sighash, commitments, PoW, signature internals). The model names the dependency but gives no budget rule. | [DEPENDENCIES](../research/DEPENDENCIES.md) | Budget the **union over consumers** (§3, F9) once R03 has the dependency edges. |
| F15 | T1 "AI-assisted cryptanalysis" | There is no parameter for unmodelled cryptanalytic progress. The sources give ranges, e.g. SHRINCS proven 121.4–122.7 bits vs a 128-bit target and a 2^58–2^59 quantum guarantee vs 64 [C17, C32], and a QROM proof loss of about 10 bits [C50]. | S07, S03 p.31 | Add an explicit cryptanalytic margin m_c in bits, filled only with sourced ranges, never a default. |
| F16 | Evidence rule | "Uncertainty" has no format, and "unknown is not pass" has no verdict code. | [research/README](../research/README.md) | Require (value, ID, tag PB/KA/D, range, units) per number and verdicts REJECT / HOLD / CONTINUE (§6). |

## 2. Adversary models

### 2.1 Symbols and units

| Symbol | Meaning | Unit |
|---|---|---|
| U, k̄, K = U·k̄ | users; mean keys per user; total public keys under the scheme | count |
| s_i, s_max = max_i s_i, S = Σ s_i | signatures made under key i; per-key maximum; total | count |
| M_sig = S, M_grind | messages signed honestly; candidate messages the adversary hashes offline (counted inside Q_c) | count |
| n | hash output length used by the construction | bits |
| T | number of independent hash targets without per-target tweak (e.g. outputs) | count |
| Q_c, p_c | classical hash evaluations; classical processors | count |
| D, p, W, R | per-machine quantum depth cap (Toffoli depth); machines; logical qubits per machine; classical memory | gates; count; qubits; bits |
| Ci | Toffoli depth of one Grover iteration against SHA-256 = 21 242 = 2^14.375 [S03 §12.2, B02] | gates |
| I = D / Ci | Grover iterations one machine can run under the cap | iterations |
| J_q = p·I | Grover iterations run by p machines under the cap | iterations |
| c_H = 2 | queries to the function per Grover iteration: one marking-oracle call, built from two reversible hash evaluations [S03 §12.1–12.2, C80; A11] | queries per iteration |
| Q_q = c_H·J_q | quantum queries to the function made by those machines | queries |
| Q_tot = Q_q + Q_c | total query budget used on the proof side (F4, F5, RC03, RC06): each classical evaluation counts as one query | queries |
| r | logical Toffoli-depth rate of one machine (free parameter, **not** a forecast) | gates/s |
| ω, Y | exposure window of a revealed key; horizon | s; years |
| ρ, N_dev, T_acc, f_acc | signatures per second per signing device; number of devices; time during which the adversary can query signing devices, T_acc = f_acc·Y·31 557 600 s (Y in years of 365.25 days; f_acc ∈ (0, 1] is a parameter, not an estimate) | 1/s; count; s; — |

### 2.2 A-C: classical adversary (T1, T3)

Knows all K public keys and every signature already published. May obtain signatures from a classical signing oracle (a device or an L2 flow) on messages of its choice, at most s_i per key i. Evaluates the hash classically Q_c times on p_c processors. Wins by a fresh-message forgery under any key (multi-key game, F05) or by a preimage of any of T commitments.

### 2.3 A-QC: quantum adversary, classical signing queries (T2, T3); baseline model

As A-C, plus a quantum computer that evaluates the **public** hash function in superposition (quantum-accessible random oracle model, QROM) with resource tuple (D, p, W, R). Signing queries stay **classical** [S31 §4.A.4, C55]; S30's bounds use exactly this split (quantum queries to the hash, classical queries to the challenge oracle) [S30 Table 1 caption, C41]. The adversary also keeps its Q_c classical hash evaluations of §2.2; the proof-side budget therefore counts both (Q_tot = Q_q + Q_c, F5). Parallel machines are modelled as independent unless noted: for unstructured search, S ≥ 1 machines of depth T search at most O(S·T²) elements, and nothing better than disjoint partitioning is possible [S32 p.2, C57; S03 §12.3 p.29, C48]. For Shor, resources are [S35] (n = 256: 2330 logical qubits, Toffoli depth 1.16·10^11) [C64]. Shor is run **once per exposed key**; no multi-key speed-up is known in the pinned sources (UR02-6).

### 2.4 A-QQ: quantum signing queries (out of baseline)

The signing oracle is queried in superposition. It would need a device that signs a quantum state of messages. Signatures here are produced by classical devices and published classically, so the baseline excludes it (assumption A3). This is a design argument, not a theorem. S31 §4.A.4 supports focusing on classical queries [C55]. The exclusion needs expert confirmation (UR02-7).

**Required tuple for any claim:** (Q_c, p_c; D, p, W, R; ω; Y) plus the metric and the oracle model (F03, F04).

### 2.5 Exposure classes and targets

**Scope of LE and SE.** LE and SE apply only to an authorization path that Shor can attack, that is, a path secured by an EC (ECDSA or Schnorr) key. An exposure event creates an LE or SE risk if and only if it (a) reveals an EC public key, or a commitment preimage that contains one, or (b) leaves another EC authorization path usable for the same output. A path whose only authorization is post-quantum (hash-based) is **not** an LE, SE or Shor target merely because its public key is known. Its risk is the multi-key, observed-signature budget (F3–F5, TG1).

| Class | Definition (proposed) | Quantum attack | Time available |
|---|---|---|---|
| LE (long exposure) | An EC public key (or a commitment preimage containing one) is known to the adversary before the owner decides to spend, and an EC authorization path for the output remains usable. | Shor against that EC key | up to Y (harvest-now, forge-later) |
| SE (short exposure) | An EC key is revealed only inside a spend, so the adversary has the window ω between first broadcast and confirmation. | Shor within ω | ω (random; not 600 s) |
| Not LE/SE (PQ-only path) | The only authorization path is post-quantum, whatever is public. | None by Shor. Budgeted by F3–F5 with observed signatures s_i. | — |

| Target | Winning condition | Budget function |
|---|---|---|
| TG1 | A fresh-message forgery under **any** of K keys | F3, F4, F5 |
| TG2 | A preimage or second preimage of any of T output commitments | F1, F2 |
| TG3 | A collision with an adversarially chosen script or tree | out of scope here (UR02-4) |
| TG4 | The private key of an exposed EC key | F6 |

### 2.6 Budget classes and grids (parameters, not predictions)

Only the **depth caps** come from a source, S31 p.17 [C54] (paraphrased): 2^40 logical gates (roughly what envisioned quantum architectures could perform serially in a year), 2^64 (roughly what classical architectures perform serially in a decade) and at most 2^96 (atomic-scale qubits with speed-of-light propagation over a millennium). The machine counts, rates r, classical budgets Q_c ∈ {2^64 … 2^128}, T ∈ {2^20, 2^25, 2^30} and K ∈ {2^20, 2^25, 2^30} below are **parameter grids chosen for the tables**. They are not estimates of any real capability. (For scale only: the census in [C31] lists 47 351 492 ≈ 2^25.5 outputs; that figure is unverified and is not an input.)

## 3. Budget functions

All functions use the symbols of §2.1. "Success" means success probability of the adversary; costs are for success ≈ 1/2 unless stated.

| ID | Function | Tag | Source / basis |
|---|---|---|---|
| F1 | Classical preimage of any of T targets **without** per-target tweak: success ≈ Q_c·T/2^n, so Q_c ≈ 2^(n−1)/T for success ½. **With** a per-target public parameter and distinct tweak each query tests one target: success ≈ Q_c/2^n. | KA (generic) / D for the tweaked case | S33 p.2–3 [C58]; S30 games allow one query per tweak [C44]; S03 p.6 [C53] |
| F2 | Quantum preimage, T targets, p machines. Oracle/free-communication model: I ≈ (π/4)·√(2^n/(p·T)) iterations per machine. Mesh model with realistic communication (S33 §2 p.6): each instance uses T small processors and P/T instances run in parallel on P small processors, so the model needs **P ≥ T**; steps ≈ √(2^n/(P·√T)) for P ≥ T, **exponents only**, constants suppressed. A mesh entry with P < T is outside the construction. Depth = I·Ci ≤ D, hence p_req = (π/4)²·2^n/(T·I²) (oracle model) when I < (π/4)·√(2^n/T). The mesh depth-cap rows additionally assume AS-mesh (one S33 step = one Grover iteration of depth Ci; not established, UR02-10). | KA (generic) | S03 §12.1 p.28; S32 [C57]; S33 §1.5, Fig. 1.4, §2 [C60, C78] |
| F3 | Few-time (subset-resilience) term. Model: a fresh message hash picks a hypertree leaf uniformly among 2^h and, in each of the k FORS trees, an index uniformly among t = 2^a; it can be used for a forgery if the indices already revealed at that leaf contain all k choices. **With the observed signatures fixed**, let m_{ℓ,j} be the number of **distinct** indices revealed in tree j at leaf ℓ: one trial against that key succeeds with ε_key = 2^(−h)·Σ_ℓ Π_{j=1..k} (m_{ℓ,j}/t) [D, C81]. **Averages** (not conditional probabilities given the observed indices): over the revealed indices, with γ_ℓ signatures at leaf ℓ, E[ε_key] = 2^(−h)·Σ_ℓ (1−(1−1/t)^(γ_ℓ))^k; over the leaves as well, for a key with s signatures, E[ε_key] is the S03 formula ε_F(s) = Σ_{γ=1..s} C(s,γ)·2^(−hγ)·(1−2^(−h))^(s−γ)·(1−(1−1/t)^γ)^k. An observed pattern can lie above or below these averages [B09]. **Multi-key, adaptive:** the adversary reads the public signatures and then chooses the key with the best observed pattern, so a trial succeeds with max_i ε_key,i, not with ε_F(s_max). In expectation over signer randomness, for fixed signature counts s_i: E[max_i ε_key,i] ≤ Σ_i ε_F(s_i) ≤ K·ε_F(s_max) [D]. **Classical grinding:** with the observations fixed, success ≤ min(1, Q_c·max_i ε_key,i); in expectation over the signatures, ≤ min(1, Q_c·K·ε_F(s_max)). **Quantum grinding** (Grover strategy, heuristic: not an upper bound over all quantum adversaries): after I iterations one machine succeeds with sin²((2I+1)·arcsin√ε) ≤ (2I+1)²·ε on a trial of success ε, so p machines reach ≲ p·(2I+1)²·ε, with ε = max_i ε_key,i (observations fixed) or K·ε_F(s_max) (in expectation). For K = 1 these are the single-key expressions. Counter-examples to the s_max-only and average-as-conditional forms: [B09]. | KA (generic; property conjectured) for ε_F; D for ε_key and the multi-key factor | S03 §13.2 p.32 [C51, C77, C81]; S30 Table 1, ITSR "conjectured" [C41, C45] |
| F4 | Proof side, **illustrative only (ILL)**. S30 Table 1 gives Θ-forms: PRF and SM-UD Θ(12q/2^(n/2)), SM-TCR, SM-DSPR and SM-PRE Θ((q+1)²/2^n), ITSR Θ((q+1)²·X) [C41]. Summing the terms of Thm 3 with every Θ constant set to 1, except the printed 12, and with the same total query count in every game gives ILL(Q) = 12·(w+2)·Q/2^(n/2) + 9·(Q+1)²/2^n + (Q+1)²·ε_F(s) (the linear part: PRF×2 and w×SM-UD; the quadratic part: 7 SM-TCR, 1 SM-PRE and 1 SM-DSPR). This is **not a proof bound**: the Θ constants are not given, the games of Thm 3 have different query budgets (q1…q8) and different adversaries, and S30 counts the classical challenge-oracle queries p separately from the quantum queries q. A concrete bound needs a derivation with constants, assumptions and a query budget per game (UR02-3). With a hybrid over K keys the illustrative value is K·ILL(Q) [D]. | ILL (single key); D (factor K) | S30 Thm 3 p.20, Table 1 p.22 [C40–C42]; hybrid argument [D] |
| F5 | Total query budget for the proof side, in **queries to the function** (the unit of q in S30 Table 1): Q_tot = Q_q + Q_c. p·D/Ci is a count of Grover **iterations** J_q, not of queries to the function. S03 §12.1 counts one call to the marking oracle per iteration, and §12.2 prices the iteration as 2·cost(SHA-256) plus two multi-controlled NOTs, that is, two reversible SHA-256 evaluations per marking-oracle call [C80]. Hence Q_q = c_H·J_q = 2·p·D/Ci, under assumption A11. Q_c is the number of classical hash evaluations of A-QC. Each is counted as one query, because a quantum adversary simulates one classical evaluation with one oracle query [D, conservative]. A mixed bound that separates classical and quantum calls could be tighter and is open (UR02-9). Table 1's p (classical queries to the challenge oracle) is a different quantity and is not Q_c. The proof side is expressed in total queries and cannot use the depth cap; the depth cap only limits Q_q. Numbers: [B08]. | accounting rule: D | S30 Table 1 caption [C41]; S03 §12.1–12.2 [C80]; [C76] |
| F6 | Shor on one exposed EC key (LE or SE class only, §2.5): time = depth/r with depth = 1.16·10^11 Toffoli depth, 2330 logical qubits (n = 256). Needed rate to fit a window ω: r ≥ depth/ω. K keys on p machines: time = K·depth/(p·r). | KA (resource estimate) | S35 Table 2 [C64, C65]; S03 p.28 [C49] |
| F7 | Signing-oracle throughput: s_attainable = ρ·N_dev·T_acc, with T_acc in seconds (ρ = signatures per second per device). Reference rate: 2^40 signatures in about 55 years on one core ⇒ ρ ≈ 633/s. | KA | S03 p.35 [C10] |
| F8 | Observed (on-chain) signatures: S_chain ≤ 2^35 per 200 years at 3 KB per signature without a block-size change. | conditional | S03 p.33 [C11] |
| F9 | System: ε_sys ≤ min(1, ε_TG1 + ε_TG2 + ε_TG4), with horizon entering through s_i(Y) = min(s_policy, ρ·N_dev·T_acc), where T_acc = f_acc·Y·31 557 600 s is an access time **in seconds** and f_acc ∈ (0, 1] the fraction of the horizon Y (years) during which the adversary can query signing devices (a parameter; [B07-E]). K(Y) (keys revealed so far), the adversary resource R(Y) of the chosen class and ω also enter. The proof-side terms use Q_tot (F5). Shared-hash consumers (F14) add their terms. | D (union bound) | — |

### 3.1 Consistency of the parameter transcription — [B01]

The sizes below are recomputed from the transcribed parameters with the FIPS 205 size formula n·(1 + k(a+1) + h + d·len). They validate the parameter columns used in [B04]: S08 Table 2 and S36 Table 1.

**Command [B01]**

```sh
python3 -c '
import math
def sig(n,h,d,a,k,lgw):
    w=2**lgw; l1=-(-8*n//lgw); l2=int(math.log2(l1*(w-1))/lgw)+1
    return n*(1+k*(a+1)+h+d*(l1+l2))
rows=[("SLH-DSA-128s  (S08 Tab.2)",16,63,7,12,14,4,7856),
("SLH-DSA-128f  (S08 Tab.2)",16,66,22,6,33,4,17088),
("SLH-DSA-192s  (S08 Tab.2)",24,63,7,14,17,4,16224),
("SLH-DSA-256f  (S08 Tab.2)",32,68,17,9,35,4,49856),
("SLH-DSA-128-24 (S36 Tab.1)",16,22,1,24,6,2,3856),
("SLH-DSA-192-24 (S36 Tab.1)",24,21,1,25,9,3,7752),
("SLH-DSA-256-24 (S36 Tab.1)",32,21,1,25,12,2,14944)]
for name,n,h,d,a,k,lgw,pub in rows:
    c=sig(n,h,d,a,k,lgw)
    ok="OK" if c==pub else "MISMATCH"
    print(f"{name}: computed {c} published {pub} {ok}")
'
```

**Raw output**

```text
SLH-DSA-128s  (S08 Tab.2): computed 7856 published 7856 OK
SLH-DSA-128f  (S08 Tab.2): computed 17088 published 17088 OK
SLH-DSA-192s  (S08 Tab.2): computed 16224 published 16224 OK
SLH-DSA-256f  (S08 Tab.2): computed 49856 published 49856 OK
SLH-DSA-128-24 (S36 Tab.1): computed 3856 published 3856 OK
SLH-DSA-192-24 (S36 Tab.1): computed 7752 published 7752 OK
SLH-DSA-256-24 (S36 Tab.1): computed 14944 published 14944 OK
```

### 3.2 Quantum search budgets (F2, F5) — [B02], [B03]

[B02] reproduces S03's own 2^28 machines at a 2^64 cap: the result is 2^28.05 with the π/4 factor that S03 omits. It also prints the serial rates implied by S31's caps.

**Command [B02]**

```sh
python3 -c '
import math
L=math.log2
Ci=2*10112+509+509
print("Grover iteration Toffoli depth (S03 s12.2): 2*10112+509+509 =",Ci,"= 2^%.3f"%L(Ci))
N=2**128; I=2**64/Ci; c=(math.pi/4)**2
print("iterations per machine at depth cap 2^64: 2^%.2f"%L(I))
print("machines p=(pi/4)^2*N/I^2 = %.4g = 2^%.2f   (S03 states 2^28 = %d)"%(c*N/I**2,L(c*N/I**2),2**28))
print("single-machine Toffoli depth (pi/4)*2^64*Ci = 2^%.2f   (S03 states 2^78)"%L(math.pi/4*2**64*Ci))
yr=365.25*86400
for e,t in ((40,1),(64,10),(96,1000)):
    print("MAXDEPTH 2^%d gates in %d yr -> implied serial rate %.3g gates/s"%(e,t,2**e/(t*yr)))
'
```

**Raw output**

```text
Grover iteration Toffoli depth (S03 s12.2): 2*10112+509+509 = 21242 = 2^14.375
iterations per machine at depth cap 2^64: 2^49.63
machines p=(pi/4)^2*N/I^2 = 2.783e+08 = 2^28.05   (S03 states 2^28 = 268435456)
single-machine Toffoli depth (pi/4)*2^64*Ci = 2^78.03   (S03 states 2^78)
MAXDEPTH 2^40 gates in 1 yr -> implied serial rate 3.48e+04 gates/s
MAXDEPTH 2^64 gates in 10 yr -> implied serial rate 5.85e+10 gates/s
MAXDEPTH 2^96 gates in 1000 yr -> implied serial rate 2.51e+18 gates/s
```

[B03] part A gives the machines needed for a single target under each cap, for four hash sizes (the sizes are a grid, not a recommendation). Part B gives multi-target costs without per-target tweaks (F1, F2). **Part B uses asymptotic exponents with suppressed constants [S33 §1.6]; do not read the third decimal.** The mesh columns of the first version used p = 1 processor for T > 1 targets. That is outside S33 §2 (p. 6), where each instance uses T small processors and P/T instances run in parallel, so P ≥ T. Part B now takes the mesh steps at the smallest in-domain P = T, prints the work P·steps, and clamps a required P up to T (an asterisk). The depth-capped mesh entries rest on AS-mesh (§5, A8). The internal processors per instance are T, the width is P (= T × number of instances), and the number of instances is P/T.

**Command [B03]**

```sh
python3 -c '
import math
L=math.log2
Ci=21242; c=(math.pi/4)**2
print("A) single target, t=1: log2 of machines p needed so that p machines, each limited to Toffoli depth D, reach success ~1")
print("   (0 = one machine suffices; includes (pi/4)^2; Ci=21242 from S03 s12.2)")
print("  n_bits |  D=2^40 |  D=2^64 |  D=2^96")
for n in (128,160,192,256):
    r=[]
    for e in (40,64,96):
        I=2**e/Ci
        p=1 if I>=math.pi/4*2**(n/2) else c*2**n/I**2
        r.append(L(p))
    print(f"  {n:6d} | {r[0]:7.1f} | {r[1]:7.1f} | {r[2]:7.1f}")
import math
L=math.log2
Ci=21242
print("B) T targets, no per-target tweak. Exponents only, constants suppressed (S33 s1.6). oracle: p machines of depth D, no P>=T limit (S32 partition).")
print("   mesh (S33 s2 p.6): T small processors per instance, P/T instances in parallel, so P >= T is required (a column with P < T is out of domain).")
print("   AS-mesh (not established): one S33 mesh step = one Grover iteration of Toffoli depth Ci, so depth cap D gives I=D/Ci steps per processor.")
print("   mesh_steps and mesh_work (P*steps) are at the smallest in-domain P = T; an asterisk marks a P_req clamped up to T. All entries are log2.")
print("  n  log2T | classical_queries | oracle_iter(1 machine) | mesh_steps(P=T) | mesh_work(P=T) | D=2^64: p_oracle / P_mesh | D=2^96: p_oracle / P_mesh")
for n in (128,160,256):
    for lt in (0,20,25,30):
        cl=n-1-lt; qo=n/2-lt/2; qm=n/2-3*lt/4; wk=n/2+lt/4
        out=[]
        for e in (64,96):
            I=L(2**e/Ci)
            po=max(0,n-lt-2*I); pm=n-lt/2-2*I; flag=""
            if pm<lt: pm=lt; flag="*"
            out.append("%.1f/%.1f%s"%(po,pm,flag))
        print(f"  {n:3d} {lt:4d} | {cl:17.1f} | {qo:22.1f} | {qm:15.2f} | {wk:14.2f} | {out[0]:>25} | {out[1]:>25}")
'
```

**Raw output**

```text
A) single target, t=1: log2 of machines p needed so that p machines, each limited to Toffoli depth D, reach success ~1
   (0 = one machine suffices; includes (pi/4)^2; Ci=21242 from S03 s12.2)
  n_bits |  D=2^40 |  D=2^64 |  D=2^96
     128 |    76.1 |    28.1 |     0.0
     160 |   108.1 |    60.1 |     0.0
     192 |   140.1 |    92.1 |    28.1
     256 |   204.1 |   156.1 |    92.1
B) T targets, no per-target tweak. Exponents only, constants suppressed (S33 s1.6). oracle: p machines of depth D, no P>=T limit (S32 partition).
   mesh (S33 s2 p.6): T small processors per instance, P/T instances in parallel, so P >= T is required (a column with P < T is out of domain).
   AS-mesh (not established): one S33 mesh step = one Grover iteration of Toffoli depth Ci, so depth cap D gives I=D/Ci steps per processor.
   mesh_steps and mesh_work (P*steps) are at the smallest in-domain P = T; an asterisk marks a P_req clamped up to T. All entries are log2.
  n  log2T | classical_queries | oracle_iter(1 machine) | mesh_steps(P=T) | mesh_work(P=T) | D=2^64: p_oracle / P_mesh | D=2^96: p_oracle / P_mesh
  128    0 |             127.0 |                   64.0 |           64.00 |          64.00 |                 28.7/28.7 |                  0.0/0.0*
  128   20 |             107.0 |                   54.0 |           49.00 |          69.00 |                 8.7/20.0* |                 0.0/20.0*
  128   25 |             102.0 |                   51.5 |           45.25 |          70.25 |                 3.7/25.0* |                 0.0/25.0*
  128   30 |              97.0 |                   49.0 |           41.50 |          71.50 |                 0.0/30.0* |                 0.0/30.0*
  160    0 |             159.0 |                   80.0 |           80.00 |          80.00 |                 60.7/60.7 |                  0.0/0.0*
  160   20 |             139.0 |                   70.0 |           65.00 |          85.00 |                 40.7/50.7 |                 0.0/20.0*
  160   25 |             134.0 |                   67.5 |           61.25 |          86.25 |                 35.7/48.2 |                 0.0/25.0*
  160   30 |             129.0 |                   65.0 |           57.50 |          87.50 |                 30.7/45.7 |                 0.0/30.0*
  256    0 |             255.0 |                  128.0 |          128.00 |         128.00 |               156.7/156.7 |                 92.7/92.7
  256   20 |             235.0 |                  118.0 |          113.00 |         133.00 |               136.7/146.7 |                 72.7/82.7
  256   25 |             230.0 |                  115.5 |          109.25 |         134.25 |               131.7/144.2 |                 67.7/80.2
  256   30 |             225.0 |                  113.0 |          105.50 |         135.50 |               126.7/141.7 |                 62.7/77.7
```

*Reading.* (1) At a 2^96 cap an n = 128 hash is searched by **one** machine of depth 2^78.0 [B02] (single target, part A, and oracle columns). Level-1-sized hashes are protected against that class only by the assumption that the class is unreachable, not by cost. (2) At a 2^64 cap, 2^28.05 machines are needed (n = 128, single target); each extra 32 bits of n multiplies it by 2^32. (3) Multi-target without tweaks lowers the quantum iteration exponent from n/2 to n/2 − log2(T)/2 in the oracle model, so T = 2^25 costs 12.5 bits in iterations (and 25 bits classically). In the mesh model, in its domain (P ≥ T), the steps fall to n/2 − 3·log2(T)/4 at P = T, but this needs P = T processors and the work P·steps rises to n/2 + log2(T)/4, above the single-target 2^(n/2). The first version's mesh gain of log2(T)/4 at p = 1 does not apply: it was outside the construction. With P clamped up to T the mesh rows no longer give a smaller machine than the oracle rows, e.g. n = 128, T = 2^30, D = 2^64: oracle p_req = 0 (one machine), mesh P = 2^30 (the first version printed 2^13.7). With per-target tweaks the multi-target loss is absent [C44, C53, F12, D].

### 3.3 Few-time term and signing budget (F3, F7, F8) — [B04]

ε_F is the probability that one fresh message hash lands on a key's already-used leaf and has all k FORS indices among revealed ones, averaged over signer randomness. Parameters are h, k, a from S08 Table 2 (128s: h=63, k=14, a=12; 128f: h=66, k=33, a=6) and S36 Table 1 (128-24: h=22, k=6, a=24). The formula is S03 §13.2 [C51]; the page image of S03 p.32 prints the requirement as 2^(−λ) ≤ Σ, and this report reads it as Σ ≤ 2^(−λ), a ceiling on a probability (§7 item 2, UR02-11). The values are for one key (K = 1); the multi-key adaptive case is in [B09]. They are generic-attack estimates for a **conjectured** property [S30 Table 1, ITSR].

**Command [B04]**

```sh
python3 -c '
import math
from decimal import Decimal as Dc, getcontext
getcontext().prec=80
def eps(qs,h,k,a):
    t=Dc(2)**a; p=Dc(1)/Dc(2)**h; q=Dc(qs); mu=q*p
    if mu>Dc(2)**16: return (1-(1-1/t)**mu)**k
    pm=(q*(1-p).ln()).exp(); tot=Dc(0); g=0
    while g<qs:
        g+=1; pm=pm*(q-g+1)/g*(p/(1-p)); term=pm*(1-(1-1/t)**g)**k; tot+=term
        if g>mu and term<tot*Dc(10)**-30 and pm<Dc(10)**-50: break
    return tot
def bits(qs,P):
    v=eps(qs,*P); return max(0.0,-float(v.ln())/math.log(2))
SETS={"128s":(63,14,12),"128f":(66,33,6),"128-24":(22,6,24)}
E=[0,4,10,16,20,24,30,40,64]
print("-log2 eps_F(q_s) per hash trial (S03 s13.2 formula); h,k,a from S08 Tab.2 / S36 Tab.1")
print("log2 q_s |"+"".join(f"{e:8d}" for e in E))
for nm,P in SETS.items():
    print(f"{nm:8s} |"+"".join(f"{bits(2**e,P):8.1f}" for e in E))
print("largest log2(q_s) with -log2 eps_F >= lambda (bisection, 0.01 resolution)")
for nm,P in SETS.items():
    row=[]
    for lam in (80,96,112,128):
        if bits(1,P)<lam: row.append("none"); continue
        lo,hi=0.0,64.0
        for _ in range(40):
            mid=(lo+hi)/2
            if bits(int(2**mid),P)>=lam: lo=mid
            else: hi=mid
        row.append(">=64 (grid cap)" if lo>63.99 else "%.2f"%lo)
    print(f"{nm:8s} lambda=80,96,112,128 ->",row)
'
```

**Raw output**

```text
-log2 eps_F(q_s) per hash trial (S03 s13.2 formula); h,k,a from S08 Tab.2 / S36 Tab.1
log2 q_s |       0       4      10      16      20      24      30      40      64
128s     |   231.0   227.0   221.0   215.0   211.0   207.0   201.0   191.0   133.7
128f     |   264.0   260.0   254.0   248.0   244.0   240.0   233.9   218.3   131.4
128-24   |   166.0   162.0   156.0   149.4   142.1   128.6    95.9    36.1     0.0
largest log2(q_s) with -log2 eps_F >= lambda (bisection, 0.01 resolution)
128s     lambda=80,96,112,128 -> ['>=64 (grid cap)', '>=64 (grid cap)', '>=64 (grid cap)', '>=64 (grid cap)']
128f     lambda=80,96,112,128 -> ['>=64 (grid cap)', '>=64 (grid cap)', '>=64 (grid cap)', '>=64 (grid cap)']
128-24   lambda=80,96,112,128 -> ['32.66', '29.99', '27.25', '24.14']
```

*Reading.* At the design limits the formula gives 133.7 bits (128s at 2^64), 131.4 bits (128f at 2^64) and 128.6 bits (128-24 at 2^24): each is at least 128, and the last gives a λ = 128 threshold of 2^24.14, 0.14 above its limit of 2^24. This is what the source's design rule predicts, so the transcription is consistent (it is **not** a proof of the formula). Beyond the limit the 128-24 set degrades fast: 95.9 bits at 2^30 (6 bits over the limit cost 32.7 bits) and 36.1 bits at 2^40 (mean-field value for mean occupancy above 2^16). These values lie beyond the S36 limit of 2^24 signatures per key and show the degradation only; they describe no admissible policy (RC04 (i), §6.1). The "largest log2 q_s" rows are the maximum signatures per key that keep ε_F ≤ 2^(−λ); for 128s and 128f the cap of the grid (2^64, the design limit) is reached for every λ ≤ 128. For classical grinding the cost is about 2^bits trials; for quantum grinding about 2^(bits/2) iterations, with parallelism limited as in F2.

Signing-oracle throughput (F7), capacity (F8), the illustrative multi-key hybrid factor (F4) and the access-time conversion (F9) are in [B07].

**Command [B07]**

```sh
python3 -c '
import math
L=math.log2
print("A) ILLUSTRATIVE hybrid/union loss: if forging ANY of K keys is bounded by K times the single-key value (derived, no source), the Theta=1 crossing point Q*_ill of B05 becomes Q*_ill/K")
q1=64-L(12*18)   # n=128,w=16 illustrative crossing point from B05
for lk in (0,20,25,30):
    print(f"  K=2^{lk}: loss {lk} bits; illustrative crossing point q*_K = 2^{q1-lk:.2f} (n=128,w=16)")
print("B) signing-oracle throughput (S03 p.35: 2^40 signatures ~ 55 years on one 4.5 GHz core)")
yr=365.25*86400; rate=2**40/(55*yr)
print("  implied rate %.1f signatures/s;  2^40 sigs at that rate: %.1f yr"%(rate,2**40/rate/yr))
for e in (24,30,35,64):
    s=2**e/rate
    print(f"  2^{e} signatures: {s:.3g} s = {s/3600:.3g} h = {s/86400/365.25:.3g} yr on one such core (rate from a different parameter set: indicative only)")
print("C) on-chain observation capacity (S03 p.33, conditional on block size and 3 KB signatures): 2^35 per 200 yr ->",
      "2^%.2f per year (S03: 2^27 per year)"%L(2**35/200))
print("D) NIST MAXDEPTH units (S31): 2^40 ~ a year, 2^64 ~ a decade, 2^96 ~ a millennium; ratios of the caps: 2^24, 2^32")
print("E) access time in seconds: T_acc = f_acc*Y*31557600 s (Y years of 365.25 days, f_acc = fraction of the horizon with signing-oracle access); s_att = rho*N_dev*T_acc with rho = %.1f/s, N_dev = 1"%rate)
for Y in (1,10):
    for f in (1.0,0.01):
        Ta=f*Y*yr
        print(f"  Y={Y:2d} yr f_acc={f:<5}: T_acc = {Ta:.4g} s -> s_att = 2^{L(rate*Ta):.2f} (2^24 = {2**24/rate:.3g} s of access, 2^30 = {2**30/rate:.3g} s)")
'
```

**Raw output**

```text
A) ILLUSTRATIVE hybrid/union loss: if forging ANY of K keys is bounded by K times the single-key value (derived, no source), the Theta=1 crossing point Q*_ill of B05 becomes Q*_ill/K
  K=2^0: loss 0 bits; illustrative crossing point q*_K = 2^56.25 (n=128,w=16)
  K=2^20: loss 20 bits; illustrative crossing point q*_K = 2^36.25 (n=128,w=16)
  K=2^25: loss 25 bits; illustrative crossing point q*_K = 2^31.25 (n=128,w=16)
  K=2^30: loss 30 bits; illustrative crossing point q*_K = 2^26.25 (n=128,w=16)
B) signing-oracle throughput (S03 p.35: 2^40 signatures ~ 55 years on one 4.5 GHz core)
  implied rate 633.5 signatures/s;  2^40 sigs at that rate: 55.0 yr
  2^24 signatures: 2.65e+04 s = 7.36 h = 0.000839 yr on one such core (rate from a different parameter set: indicative only)
  2^30 signatures: 1.69e+06 s = 471 h = 0.0537 yr on one such core (rate from a different parameter set: indicative only)
  2^35 signatures: 5.42e+07 s = 1.51e+04 h = 1.72 yr on one such core (rate from a different parameter set: indicative only)
  2^64 signatures: 2.91e+16 s = 8.09e+12 h = 9.23e+08 yr on one such core (rate from a different parameter set: indicative only)
C) on-chain observation capacity (S03 p.33, conditional on block size and 3 KB signatures): 2^35 per 200 yr -> 2^27.36 per year (S03: 2^27 per year)
D) NIST MAXDEPTH units (S31): 2^40 ~ a year, 2^64 ~ a decade, 2^96 ~ a millennium; ratios of the caps: 2^24, 2^32
E) access time in seconds: T_acc = f_acc*Y*31557600 s (Y years of 365.25 days, f_acc = fraction of the horizon with signing-oracle access); s_att = rho*N_dev*T_acc with rho = 633.5/s, N_dev = 1
  Y= 1 yr f_acc=1.0  : T_acc = 3.156e+07 s -> s_att = 2^34.22 (2^24 = 2.65e+04 s of access, 2^30 = 1.69e+06 s)
  Y= 1 yr f_acc=0.01 : T_acc = 3.156e+05 s -> s_att = 2^27.57 (2^24 = 2.65e+04 s of access, 2^30 = 1.69e+06 s)
  Y=10 yr f_acc=1.0  : T_acc = 3.156e+08 s -> s_att = 2^37.54 (2^24 = 2.65e+04 s of access, 2^30 = 1.69e+06 s)
  Y=10 yr f_acc=0.01 : T_acc = 3.156e+06 s -> s_att = 2^30.90 (2^24 = 2.65e+04 s of access, 2^30 = 1.69e+06 s)
```

*Reading.* (A) An illustrative hybrid reduction to a single-key value multiplies it by K, so at K = 2^25 the Θ = 1 crossing point for n = 128, w = 16 moves from Q = 2^56.25 to 2^31.25 total queries [D, ILL]. This is not a proof bound. No pinned source gives a multi-key proof (N12). (B) The 55-year figure is S03's [C10]; the shorter times for 2^24 and 2^30 use the same rate on a different parameter set and are **indicative only**. They show that an attacker with a signing oracle needs hours to months, not centuries, to exhaust a 2^24–2^30 budget on one core. That is why the limit must be enforced by policy (F07, RC04). (C) The on-chain figure bounds **observed** signatures only; it does not bound oracle signatures. (E) The access time is expressed in seconds, T_acc = f_acc·Y·31 557 600 s. The product ρ·Y of the first version mixed signatures per second with years. With ρ = 633.5/s, one core with access during 1 % of one year reaches 2^27.57 signatures, and 2^24 signatures need 7.4 hours of access. f_acc is a parameter of the threat class that the maintainers adopt, not estimated here.

### 3.4 Total query budget on the proof side (F5) — [B08]

A-QC receives Q_c classical hash evaluations as well as quantum queries. Its depth-capped machines run J_q = p·D/Ci Grover iterations, which are Q_q = 2·J_q queries to the function (F5, A11). [B08] counts both kinds in one budget Q_tot = Q_q + Q_c (F5, A9) and compares it with the illustrative crossing point Q*_ill of [B05] (n = 128, w = 16: 2^56.25), divided by K for K keys ([B07-A]). The values of p, D, Q_c and K are grid parameters, not estimates. Every verdict in the output is ILL.

**Command [B08]**

```sh
python3 -c '
import math
L=math.log2
Ci=21242; cH=2
qs=64-L(12*18)
print("J = p*D/Ci counts Grover iterations (p machines, D/Ci each). Q_q = cH*J counts quantum queries to the function, cH=2: one marking-oracle call per iteration = 2 reversible hash evaluations (S03 s12.1-12.2, C80; assumption A11).")
print("Q_tot = Q_q + Q_c; Q_c = classical hash evaluations, each counted as one query (one oracle query simulates one classical evaluation; conservative, UR02-9).")
print("illustrative crossing point, Theta=1, n=128, w=16 (B05): log2 Q* = %.2f; with K keys log2 Q*_K = log2 Q* - log2 K (B07-A)"%qs)
print("  log2 p | log2 D | log2 J | log2 Q_q | log2 Q_c | log2 Q_tot | Q_tot>=Q*_K at log2 K = 0 / 20 / 30 | Q_q alone >= Q*_K at log2 K = 0 / 20 / 30")
for lp,e in ((0,40),(0,64),(28.05,64)):
    J=2**lp*2**e/Ci
    Qq=cH*J
    for lqc in (None,56,64):
        Qc=0 if lqc is None else 2**lqc
        Qt=Qq+Qc
        lq="-" if lqc is None else lqc
        f1=" / ".join("yes" if L(Qt)>=qs-lk else "no " for lk in (0,20,30))
        f2=" / ".join("yes" if L(Qq)>=qs-lk else "no " for lk in (0,20,30))
        print(f"  {lp:6.2f} | {e:6d} | {L(J):6.2f} | {L(Qq):8.2f} | {lq:>8} | {L(Qt):10.2f} | {f1:^35} | {f2}".rstrip())
J1=2**40/Ci
print("first row at K=2^30: log2 J = %.3f (iterations) < log2 Q*_K = %.3f <= log2 Q_q = %.3f (queries to the function)"%(L(J1),qs-30,L(cH*J1)))
'
```

**Raw output**

```text
J = p*D/Ci counts Grover iterations (p machines, D/Ci each). Q_q = cH*J counts quantum queries to the function, cH=2: one marking-oracle call per iteration = 2 reversible hash evaluations (S03 s12.1-12.2, C80; assumption A11).
Q_tot = Q_q + Q_c; Q_c = classical hash evaluations, each counted as one query (one oracle query simulates one classical evaluation; conservative, UR02-9).
illustrative crossing point, Theta=1, n=128, w=16 (B05): log2 Q* = 56.25; with K keys log2 Q*_K = log2 Q* - log2 K (B07-A)
  log2 p | log2 D | log2 J | log2 Q_q | log2 Q_c | log2 Q_tot | Q_tot>=Q*_K at log2 K = 0 / 20 / 30 | Q_q alone >= Q*_K at log2 K = 0 / 20 / 30
    0.00 |     40 |  25.63 |    26.63 |        - |      26.63 |           no  / no  / yes           | no  / no  / yes
    0.00 |     40 |  25.63 |    26.63 |       56 |      56.00 |           no  / yes / yes           | no  / no  / yes
    0.00 |     40 |  25.63 |    26.63 |       64 |      64.00 |           yes / yes / yes           | no  / no  / yes
    0.00 |     64 |  49.63 |    50.63 |        - |      50.63 |           no  / yes / yes           | no  / yes / yes
    0.00 |     64 |  49.63 |    50.63 |       56 |      56.03 |           no  / yes / yes           | no  / yes / yes
    0.00 |     64 |  49.63 |    50.63 |       64 |      64.00 |           yes / yes / yes           | no  / yes / yes
   28.05 |     64 |  77.68 |    78.68 |        - |      78.68 |           yes / yes / yes           | yes / yes / yes
   28.05 |     64 |  77.68 |    78.68 |       56 |      78.68 |           yes / yes / yes           | yes / yes / yes
   28.05 |     64 |  77.68 |    78.68 |       64 |      78.68 |           yes / yes / yes           | yes / yes / yes
first row at K=2^30: log2 J = 25.625 (iterations) < log2 Q*_K = 26.245 <= log2 Q_q = 26.625 (queries to the function)
```

*Reading.* (1) Counting only Q_q (right-hand column, the budget of the first version) understates Q_tot as soon as Q_c is of the order of Q_q or larger. At p = 1 and D = 2^40, Q_q = 2^26.63; with Q_c = 2^64 the total is 2^64, which is above Q*_ill for every K shown. (2) Because each classical evaluation is charged as a full oracle query, the accounting is conservative. Q_c = 2^64 classical evaluations already exceed Q*_ill = 2^56.25, although a classical preimage search with that many evaluations succeeds with probability about 2^(64−128) (F1). The excess shows how loose the accounting is under the Θ = 1 reading and why a mixed bound is wanted (UR02-9). (3) Neither the crossing point nor the yes/no entries are proof statements (F4, RC03, RC06). (4) The unit matters at the margin. In the first row at K = 2^30, the iteration count 2^25.625 lies below the illustrative crossing point 2^26.245 and the query count 2^26.625 lies above it; the previous version compared the iteration count and read "no".

### 3.5 Adaptive key selection (F3) — [B09]

A multi-key adversary reads the public signatures before it chooses which key to attack. [B09] recomputes a synthetic counter-example to the form ε_F(s_max): the 128f parameters (h = 66, k = 33, a = 6), K = 2^30 keys with s_i = 2^18 signatures each, so s_max = 2^18. The example was proposed in the independent review of the first version; the numbers below were recomputed here with Decimal arithmetic. The second part of the output fixes the observed indices (example proposed in the independent review of `3a7315a`) and compares ε_key of F3 with its average.

**Command [B09]**

```sh
python3 -c '
import math
from decimal import Decimal as Dc, getcontext
from fractions import Fraction as Fr
from itertools import product
getcontext().prec=80
def lg(x): return float(x.ln()/Dc(2).ln())
h,k,a=66,33,6; t=Dc(2)**a; s=2**18; K=2**30; p=Dc(1)/Dc(2)**h
print("synthetic example: 128f (S08 Tab.2: h=66, k=33, a=6), K=2^30 keys, s_i=2^18 signatures each (all equal, so s_max=2^18)")
epsF=sum(Dc(math.comb(s,g))*p**g*(1-p)**(s-g)*(1-(1-1/t)**g)**k for g in range(1,6))
print("eps_F(s_max=2^18), terms gamma=1..5 (S03 s13.2 formula): 2^%.2f"%lg(epsF))
prep=1-(-Dc(s)*(Dc(s)-1)/2*p).exp()
print("P(a given key has a repeated hypertree leaf) = 2^%.3f"%lg(prep))
pany=1-(1-prep)**K
print("P(at least one of the K keys has a repeated leaf) = %.5f"%pany)
epair=p*(Dc(s-2)*(1/t)**k+(1-(1-1/t)**2)**k)
print("per-trial success, AVERAGED over the revealed FORS indices, of a key with exactly one doubly used leaf (all other leaves used once): 2^%.2f"%lg(epair))
lo=pany*epair
print("E[max_i eps_key_i] >= P(any repeat)*that average = 2^%.2f  (attacker picks that key after seeing the public signatures)"%lg(lo))
print("ratio to eps_F(s_max): %.0f = 2^%.2f"%(lo/epsF,lg(lo/epsF)))
print("conservative multi-key bound sum_i eps_F(s_i) = K*eps_F(s_max) = 2^%.2f ; >= the value above: %s"%(lg(K*epsF),K*epsF>=lo))
print("--- observations fixed: one leaf with two signatures that show two DISTINCT indices in each of the 33 trees")
obs=p*(Dc(2)/t)**k
avg=p*(1-(1-1/t)**2)**k
col=p*(1/t)**k
print("leaf term with observations fixed, 2^-h*prod_j(m_j/t), every m_j=2: 2^%.4f"%lg(obs))
print("average over the indices, 2^-h*(1-(1-1/t)^2)^k: 2^%.4f ; below the observed term: %s"%(lg(avg),avg<obs))
print("every m_j=1 (both signatures chose the same index in every tree): 2^%.4f"%lg(col))
print("P(every m_j=2) = (63/64)^33 = %.4f"%((63/64)**33))
mean=sum(math.comb(k,d)*(1-1/t)**d*(1/t)**(k-d)*p*(Dc(2)/t)**d*(1/t)**(k-d) for d in range(k+1))
print("expectation of the observed term over all index patterns: 2^%.4f"%lg(mean))
tt,kk,g=4,2,3
tot=Fr(0)
for draw in product(range(tt),repeat=kk*g):
    v=Fr(1)
    for j in range(kk): v*=Fr(len(set(draw[j*g:(j+1)*g])),tt)
    tot+=v
ex=tot/tt**(kk*g); fm=(1-(1-Fr(1,tt))**g)**kk
print("exhaustive check, t=4, k=2, 3 signatures on one leaf: E[prod_j m_j/t] = %s ; (1-(1-1/t)^3)^2 = %s ; equal: %s"%(ex,fm,ex==fm))
e=2.0**-40; I=1000
print("Grover on one machine, eps=2^-40, I=1000 iterations: success/eps = sin^2((2I+1)asin(sqrt(eps)))/eps = %.0f ; (2I+1)^2 = %d ; (I+1)^2 = %d"%(math.sin((2*I+1)*math.asin(math.sqrt(e)))**2/e,(2*I+1)**2,(I+1)**2))
'
```

**Raw output**

```text
synthetic example: 128f (S08 Tab.2: h=66, k=33, a=6), K=2^30 keys, s_i=2^18 signatures each (all equal, so s_max=2^18)
eps_F(s_max=2^18), terms gamma=1..5 (S03 s13.2 formula): 2^-246.00
P(a given key has a repeated hypertree leaf) = 2^-31.000
P(at least one of the K keys has a repeated leaf) = 0.39347
per-trial success, AVERAGED over the revealed FORS indices, of a key with exactly one doubly used leaf (all other leaves used once): 2^-231.37
E[max_i eps_key_i] >= P(any repeat)*that average = 2^-232.72  (attacker picks that key after seeing the public signatures)
ratio to eps_F(s_max): 9953 = 2^13.28
conservative multi-key bound sum_i eps_F(s_i) = K*eps_F(s_max) = 2^-216.00 ; >= the value above: True
--- observations fixed: one leaf with two signatures that show two DISTINCT indices in each of the 33 trees
leaf term with observations fixed, 2^-h*prod_j(m_j/t), every m_j=2: 2^-231.0000
average over the indices, 2^-h*(1-(1-1/t)^2)^k: 2^-231.3734 ; below the observed term: True
every m_j=1 (both signatures chose the same index in every tree): 2^-264.0000
P(every m_j=2) = (63/64)^33 = 0.5947
expectation of the observed term over all index patterns: 2^-231.3734
exhaustive check, t=4, k=2, 3 signatures on one leaf: E[prod_j m_j/t] = 1369/4096 ; (1-(1-1/t)^3)^2 = 1369/4096 ; equal: True
Grover on one machine, eps=2^-40, I=1000 iterations: success/eps = sin^2((2I+1)asin(sqrt(eps)))/eps = 4003996 ; (2I+1)^2 = 4004001 ; (I+1)^2 = 1002001
```

*Reading.* (1) The adversary can pick a key that has a doubly used hypertree leaf. Such a key exists with probability 0.39347 (the expected number of them is 2^30·2^−31 = 0.5). Averaged over its revealed FORS indices, one fresh message succeeds against it with probability 2^−231.37 (the choice of the key above depends only on the leaves, and the indices are independent of the leaves), so the expected best-key success is at least 2^−232.72, which is 9 953 = 2^13.28 times ε_F(s_max) = 2^−246.00. A bound that uses ε_F(s_max) alone is therefore too small in the multi-key adaptive case. (2) The conservative bound E[max_i ε_key,i] ≤ Σ_i ε_F(s_i) = K·ε_F(s_max) = 2^−216.00 holds [D]: the expectation of a maximum of non-negative terms is at most the expectation of their sum. It is loose by 2^16.7 in this example. With the observed signatures fixed, the success probability is max_i ε_key,i (F3), which depends on the observed indices; no tail bound on it is derived here. (3) The example is one parameter set and one distribution of s_i. It is not a general bound and not a security claim. It uses the key-independent average ε_F of S03 §13.2 (C51), whose printed inequality direction is UR02-11. (4) An average is not a conditional probability. With two signatures at one leaf that show two distinct indices in every tree (probability 0.5947), the leaf contributes 2^(−66)·(2/64)^33 = 2^−231, more than the average 2^−231.3734; if both signatures show the same index in every tree it contributes 2^−264. (5) The last two lines check the average identity exhaustively on a small case and the Grover factor (2I+1)² used in F3.

## 4. Proof bound vs known attack

| Quantity | Proof side (ILL unless marked PB) | Generic attack estimate (KA) | Gap | Documented in |
|---|---|---|---|---|
| Quantum SM-UD / PRF at n = 128 | Printed form Θ(12·q/2^(n/2)) per property [C41, C42]. ILL (Θ = 1, summed linear terms of Thm 3, F4): 12·(w+2)·Q/2^(n/2), equal to 1 at Q*_ill = 2^56.25 (w = 16) or 2^57.83 (w = 4) [B05]. Not a proof bound | Grover preimage search on **one hash instance**: J_G = (π/4)·2^(n/2) = 2^63.65 iterations, that is Q_G = 2·J_G = 2^64.65 queries to the function [A11], no depth cap. This is the cost of one preimage search, not an estimate of the best attack on the whole signature | 8.4 bits (w = 16) and 6.8 bits (w = 4) between Q_G and Q*_ill [B05, D]. An illustrative distance, not a measured proof loss. S30 says its UD/PRF attacks match the bound only at non-negligible probability [§8, App. F] | S30 p.22, p.36 [C46, C69]; S03 p.31 prints about 10 bits [C50] |
| Same, depth cap D = 2^64 | unchanged (ILL ignores depth) | one-instance search: Q_G = 2·(π/4)²·2^n/I = 2^78.7 queries for n = 128 | **22.4 bits** (w = 16) [B05], illustrative distance | [D] |
| Same, depth cap D = 2^96 | unchanged | one machine: Q_G = 2^64.65 queries | 8.4 bits [B05], illustrative distance | [D] |
| SM-TCR | Θ((q+1)²/2^n), proven in the source, constants unstated | same order (Grover second-preimage) | constants only | S30 Table 1 [C41] |
| SM-DSPR | Θ((q+1)²/2^n), **conjectured**; unconditional bound loses a factor T (number of targets) | second-preimage search | **factor T** (proof loss), unless conjecture holds | S30 p.22–23 [C43] |
| SM-PRE | Θ((q+1)²/2^n), based on the SM-DSPR conjecture | preimage search | factor T unconditional | S30 p.22–23 [C43] |
| ITSR (message hash) | Θ((q+1)²·X), **conjectured** | grinding, same expression (single key; for K keys see the K-keys row) | none (same formula) | S30 Table 1 [C41] |
| K keys | K·ILL(Q_tot) by hybrid [D]; no source (N12) | per-trial success against the best observed key, in expectation over signer randomness: E[max_i ε_key,i] ≤ K·ε_F(s_max) [D]; the example of [B09] already gives 2^13.28 × ε_F(s_max), so ε_F(s_max) alone is **not** an upper bound | up to a **factor K** (log2 K bits) | [D]; [B09]; no source (N12) |
| SPHINCS+ at SLH-DSA-128 parameters | with all property bounds taken as 2^−n: about 123 bits; with QROM bounds that "have factors up to 32" (the printed numeral 32): about 10 bits lost, needs about a 138-bit output | — | about 5 bits (128 → 123), about 10 bits (QROM) as printed in the source; the derivation of 10 bits is not shown in the text read | S03 p.31 [C50] |
| SHRINCS (secondary) | proven 121.4–122.7 bits classical; quantum guarantee to about 2^58.0–2^59.2 hash computations; 3 unproven assumptions | stated target about 128 / 64 bits | classical 5.3–6.6 bits; quantum 4.8–6.0 bits (hand calculation: 128−122.7, 128−121.4; 64−59.2, 64−58.0) | S07 [C17, C32]; primary unpinned (U7) |
| Shor, n = 256 | none (resource estimate, not a proof) | 1.16·10^11 Toffoli depth, 2330 logical qubits [S35, B06]; S03 states 2^37 = 1.37·10^11 | — | [C49, C64] |
| Cost-model spread | — | same nominal Grover attack: 2^14.37 Toffoli depth per iteration [S03] vs 2^26.15 surface-code cycles per iteration [S34]; ratio 2^11.77 [B06] | different circuits and units; **not like-for-like and not a multiplier** for any depth-capped machine count (§5) | [C62, C63] |

[B05] below computes the first four rows. Both sides of the gap are specific: the proof side is the **illustrative** Θ = 1 sum of F4, and the attack side is the cost of **one** generic Grover preimage search. Neither is a proof bound, and the attack side says nothing about the best attack on a whole signature scheme. The constant 12(w+2) with w = 16 is 216 = 2^7.75. S03 p.31 prints "about 10 bits" for QROM bounds with "factors up to 32"; the text read does not show how the 10 bits follow, and no link between that figure and the 7.75 bits of this illustrative calculation is established (N10, UR02-2).

**Command [B05]**

```sh
python3 -c '
import math
L=math.log2
Ci=21242; g=math.pi/4; cH=2
rows=[("128s",128,16),("128-24",128,4),("192s",192,16),("192-24",192,8),("256s",256,16),("256-24",256,4)]
print("ILLUSTRATIVE (tag ILL). S30 Thm 3 + Table 1 with every Theta constant set to 1 except the printed 12; linear terms (PRF x2, w x SM-UD) summed: L(Q)=12*(w+2)*Q/2^(n/2).")
print("Q is the same total query count in every game; Thm 3 uses different per-game query counts and S30 counts classical challenge-oracle queries separately, so L(Q) is NOT a proof bound.")
print("Q*_ill = 2^(n/2)/(12(w+2)) is where L(Q) reaches 1 under that reading.")
print("Generic Grover preimage search on ONE hash instance (S03 s12 / S32 / S33 s2): total iterations J_G = (pi/4)*2^(n/2) with no depth cap;")
print("with per-machine Toffoli-depth cap D (I=D/Ci iterations): J_G = (pi/4)^2 * 2^n / I when I < (pi/4)*2^(n/2)")
print("Q*_ill counts queries to the function, so the search is converted to the same unit: Q_G = cH*J_G with cH=2 evaluations per iteration (S03 s12.1-12.2, C80; assumption A11).")
print("gap = log2(Q_G/Q*_ill): distance between that one-instance search cost and the illustrative crossing point. Not a measured proof loss; says nothing about the best attack on a whole signature scheme.")
print("set      n   w | log2 Q*_ill | gap no cap | gap D=2^40 | gap D=2^64 | gap D=2^96")
for nm,n,w in rows:
    qs=n/2-L(12*(w+2)); out=[]
    out.append(L(cH*g)+n/2-qs)
    for e in (40,64,96):
        I=2**e/Ci
        qka=g*2**(n/2) if I>=g*2**(n/2) else g*g*2**n/I
        out.append(L(cH*qka)-qs)
    print(f"{nm:8s}{n:3d}{w:4d} | {qs:11.2f} | {out[0]:10.2f} | {out[1]:11.2f} | {out[2]:10.2f} | {out[3]:10.2f}")
print("order-of-magnitude comparison with S07/C32 (quantum guarantee reported to stop at about 2^58.0-2^59.2 hash computations; not a validation): log2 Q*_ill for n=128, w=4 and w=16 ->",
      "%.2f and %.2f"%(64-L(12*6),64-L(12*18)))
print("constant factor alone: log2(12*(w+2)) for w=16 is %.2f bits (S03 s13 prints about 10 bits; no link established, N10)"%L(12*18))
'
```

**Raw output**

```text
ILLUSTRATIVE (tag ILL). S30 Thm 3 + Table 1 with every Theta constant set to 1 except the printed 12; linear terms (PRF x2, w x SM-UD) summed: L(Q)=12*(w+2)*Q/2^(n/2).
Q is the same total query count in every game; Thm 3 uses different per-game query counts and S30 counts classical challenge-oracle queries separately, so L(Q) is NOT a proof bound.
Q*_ill = 2^(n/2)/(12(w+2)) is where L(Q) reaches 1 under that reading.
Generic Grover preimage search on ONE hash instance (S03 s12 / S32 / S33 s2): total iterations J_G = (pi/4)*2^(n/2) with no depth cap;
with per-machine Toffoli-depth cap D (I=D/Ci iterations): J_G = (pi/4)^2 * 2^n / I when I < (pi/4)*2^(n/2)
Q*_ill counts queries to the function, so the search is converted to the same unit: Q_G = cH*J_G with cH=2 evaluations per iteration (S03 s12.1-12.2, C80; assumption A11).
gap = log2(Q_G/Q*_ill): distance between that one-instance search cost and the illustrative crossing point. Not a measured proof loss; says nothing about the best attack on a whole signature scheme.
set      n   w | log2 Q*_ill | gap no cap | gap D=2^40 | gap D=2^64 | gap D=2^96
128s    128  16 |       56.25 |       8.41 |       46.43 |      22.43 |       8.41
128-24  128   4 |       57.83 |       6.82 |       44.85 |      20.85 |       6.82
192s    192  16 |       88.25 |       8.41 |       78.43 |      54.43 |      22.43
192-24  192   8 |       89.09 |       7.56 |       77.58 |      53.58 |      21.58
256s    256  16 |      120.25 |       8.41 |      110.43 |      86.43 |      54.43
256-24  256   4 |      121.83 |       6.82 |      108.85 |      84.85 |      52.85
order-of-magnitude comparison with S07/C32 (quantum guarantee reported to stop at about 2^58.0-2^59.2 hash computations; not a validation): log2 Q*_ill for n=128, w=4 and w=16 -> 57.83 and 56.25
constant factor alone: log2(12*(w+2)) for w=16 is 7.75 bits (S03 s13 prints about 10 bits; no link established, N10)
```

### 4.1 Shor-side budget (F6) — [B06]

**Command [B06]**

```sh
python3 -c '
import math
L=math.log2
n=256
print("Roetteler et al (S35) n=256: qubits 9n+2*ceil(log2 n)+10 =",9*n+2*math.ceil(L(n))+10,"(Table 2: 2330)")
tof=448*n**3*L(n)+4090*n**3
print("Toffoli gates upper formula 448n^3 log2 n + 4090 n^3 = %.4g (Table 2: 1.26e11)"%tof)
depth=1.16e11
print("Toffoli depth (Table 2) = 1.16e11 = 2^%.2f (S03 states 2^37)"%L(depth))
print("seconds to break ONE key at logical Toffoli-depth rate r (no error-correction overhead; r is a free parameter, not a forecast)")
for r in (1e3,1e5,1e7,1e9):
    s=depth/r
    print(f"  r={r:7.0e}/s -> {s:10.3g} s = {s/3600:9.3g} h = {s/86400/365.25:9.3g} yr")
for w,name in ((600,"10 min (C05 block interval 600 s)"),(3600,"1 h")):
    print(f"  rate needed to finish one key inside window {name}: {depth/w:.3g} Toffoli-depth/s")
print("machines p to break K keys within Y years at rate r (one key per machine at a time; no batching speed-up assumed, see UR02-6)")
for K in (2**20,2**25):
    for r in (1e5,1e7):
        for Y in (1,10):
            p=K*depth/r/(Y*365.25*86400)
            print(f"  K=2^{int(L(K))} r={r:.0e}/s Y={Y:2d} yr -> p = {p:.3g}")
# model-dependence of costing the same nominal attack (S03 vs S34)
S34_cycles=2**153.8; iters=math.pi/4*2**128
print("S34 abstract: 2^153.8 surface-code cycles for SHA-256 preimage Grover; per iteration = 2^%.2f cycles vs S03 2^%.2f Toffoli depth: ratio 2^%.2f"%(L(S34_cycles/iters),L(21242),L(S34_cycles/iters/21242)))
'
```

**Raw output**

```text
Roetteler et al (S35) n=256: qubits 9n+2*ceil(log2 n)+10 = 2330 (Table 2: 2330)
Toffoli gates upper formula 448n^3 log2 n + 4090 n^3 = 1.287e+11 (Table 2: 1.26e11)
Toffoli depth (Table 2) = 1.16e11 = 2^36.76 (S03 states 2^37)
seconds to break ONE key at logical Toffoli-depth rate r (no error-correction overhead; r is a free parameter, not a forecast)
  r=  1e+03/s ->   1.16e+08 s =  3.22e+04 h =      3.68 yr
  r=  1e+05/s ->   1.16e+06 s =       322 h =    0.0368 yr
  r=  1e+07/s ->   1.16e+04 s =      3.22 h =  0.000368 yr
  r=  1e+09/s ->        116 s =    0.0322 h =  3.68e-06 yr
  rate needed to finish one key inside window 10 min (C05 block interval 600 s): 1.93e+08 Toffoli-depth/s
  rate needed to finish one key inside window 1 h: 3.22e+07 Toffoli-depth/s
machines p to break K keys within Y years at rate r (one key per machine at a time; no batching speed-up assumed, see UR02-6)
  K=2^20 r=1e+05/s Y= 1 yr -> p = 3.85e+04
  K=2^20 r=1e+05/s Y=10 yr -> p = 3.85e+03
  K=2^20 r=1e+07/s Y= 1 yr -> p = 385
  K=2^20 r=1e+07/s Y=10 yr -> p = 38.5
  K=2^25 r=1e+05/s Y= 1 yr -> p = 1.23e+06
  K=2^25 r=1e+05/s Y=10 yr -> p = 1.23e+05
  K=2^25 r=1e+07/s Y= 1 yr -> p = 1.23e+04
  K=2^25 r=1e+07/s Y=10 yr -> p = 1.23e+03
S34 abstract: 2^153.8 surface-code cycles for SHA-256 preimage Grover; per iteration = 2^26.15 cycles vs S03 2^14.37 Toffoli depth: ratio 2^11.77
```

*Reading.* One key needs 1.16·10^11 logical Toffoli layers. A window of 10 minutes would need about 1.9·10^8 layers per second on one machine; a one-hour window about 3.2·10^7. Whether any machine could reach such a rate is **not** known to this report. The rate r is a free parameter. The depth counts logical Toffoli layers only (no fault-tolerance overhead) and S35's Table 2 row is for a generic 256-bit prime-field curve, simulated for NIST P-256. It applies to secp256k1 only by assumption of equal bit length (C65). Post-2017 improvements are not pinned (N13), so this is neither a lower nor an upper bound on the true cost.

## 5. Assumptions and uncertainties

| ID | Assumption (AS) | If false |
|---|---|---|
| A1 | The hash function behaves as a random oracle for the generic-attack estimates of F1–F3 (no structural attack on SHA-256 or its truncations). Non-assumption of the model: no backdoor and no break is claimed either. | All KA columns are void. |
| A2 | The proof properties of S30 Table 1 hold as stated (SM-DSPR, SM-PRE and ITSR are conjectured there). | PB rows become HOLD (RC08). |
| A3 | No quantum signing queries (§2.4). | Re-do F4 with quantum-signing proofs; none is pinned. |
| A4 | Signature counts s_i are bounded by enforced policy (F07). | RC04. |
| A5 | Independent machines are the best parallelism for the search (S32); no entanglement-based gain, and no communication cost advantage beyond S33. | Depth-capped rows [B03] decrease. |
| A6 | Per-key public parameters and position tweaks are present in every hash call (F12). | Use T-gain rows. |
| A7 | The Ci value (S03 §12.2, from a cited depth-optimised SHA-256 circuit) is representative. | See range below. |
| A8 | AS-mesh: one S33 mesh step corresponds to one Grover iteration of Toffoli depth Ci, so that a Toffoli-depth cap D bounds the steps per processor by D/Ci (not established, UR02-10). | The depth-capped mesh entries of [B03] are void. |
| A9 | One classical hash evaluation is no stronger than one quantum oracle query, so Q_tot = Q_q + Q_c is a valid conservative query budget on the proof side. | F5 and [B08] are void; a mixed bound is needed (UR02-9). |
| A10 | The adversary may read every public signature before it chooses a key to attack (F3). | If keys are not observed before an attack, K·ε_F(s_max) overstates the multi-key term. It bounds the term in expectation over signer randomness only; a particular observed pattern can exceed it. |
| A11 | Unit conversion of F5: each Grover iteration spends c_H = 2 queries to the function [C80]; one reversible SHA-256 evaluation of S03's circuit counts as one query in the sense of S30's q; the searched predicate evaluates the function once; and each machine runs one function circuit at a time. | Q_q = 2·p·D/Ci is wrong. A predicate with several function evaluations has a different c_H. A machine that runs several circuits in parallel (more width W) makes more queries under the same depth cap, and a depth cap alone does not bound them. |

| Quantity | Range or spread (source) | Effect |
|---|---|---|
| Cost of one Grover iteration | 2^14.37 Toffoli depth [S03] vs 2^26.15 surface-code cycles [S34 derived, B06]; ratio 2^11.77 | **Not a multiplier.** The two figures are in different units (Toffoli depth vs surface-code cycles). p_req ∝ (Ci/D)² holds only if Ci and D are in one unit, and D is a Toffoli-depth cap (S31, S03), so S34's cycles per iteration cannot be set against it. A conversion needs cycles per Toffoli layer and the code distance, which no pinned source gives. **No conversion is attempted and no machine-count multiplier is stated** (UR02-10). The ratio only shows the spread between cost models. |
| Depth cap D | 2^40 to 2^96 [S31] (a 2^56 spread; sets the class) | p_req ranges from 2^204.1 machines (n = 256, D = 2^40) to one machine (n = 128, D = 2^96) [B03] |
| Proof loss, level 1 | 7.75 bits (constant of the linear term with Θ = 1, ILL, [B05]) and about 10 bits printed in S03 p.31 [C50]; no link between the two is established (N10) | Whether n = 128 or 138 bits is needed is open |
| SHRINCS proven margin | classical 5.3–6.6 bits, quantum 4.8–6.0 bits below target [S07] | The stated target exceeds the proven bound [C17] |
| Shor depth | 1.16·10^11 [S35] vs 2^37 = 1.37·10^11 [S03] | 18 % spread; later literature unpinned (N13) |
| Multi-target gain | Oracle model: exponent −log2(T)/2 on iterations. Mesh model, in its domain (P ≥ T): steps −3·log2(T)/4 at P = T, while the work P·steps rises by log2(T)/4 [S33 §2; B03] | At T = 2^25: 12.5 bits fewer oracle iterations; 18.75 bits fewer mesh steps at the cost of P = 2^25 processors (exponents only) |

R01 limits that propagate: **U1** (S03 PDF pinned through an archive copy, live PDF not compared), **U2** (companion parameter scripts unpinned and without a licence, so S03's parameter tables were not reproduced; this report reproduces the formula only), **U7** (SHRINCS Security-Analysis and SP 800-230 were unpinned in R01; SP 800-230 is now S36, SHRINCS analysis remains unpinned).

## 6. Reject criteria

Verdicts: **REJECT** drops the claim, parameter set or candidate. **HOLD** means unknown or unresolved and is not a pass; it blocks gate G2 per [security/README](../security/README.md). **CONTINUE** means only "enter the next analysis"; it never means secure. λ_c, λ_q, D, p and Y are **inputs that the maintainers set (target level is OPEN)**; each rule must be evaluated for every class in §2.6.

| ID | Condition | Verdict | Check |
|---|---|---|---|
| RC01 | A security claim lacks a source ID or reproducible calculation, a parameter set, the tuple (Q_c, p_c; D, p, W, R; ω; Y), the metric, units or an uncertainty range. | REJECT the claim | F04, F16 |
| RC02 | The argument covers one key and one target at 128-bit preimage level only. | HOLD (REJECT for G2) | THREAT_MODEL §Security definition |
| RC03 | No multi-key bound, or K·ILL(Q_tot) ≥ 1 for the declared K and class. The illustrative value only shows where a Θ = 1 reading gives no guarantee; it is not a derived bound. | HOLD. REJECT only if a derived bound (constants, assumptions, query budget per game) is ≥ 1. | [B07-A], [B08]; Q_tot = 2·p·D/Ci + Q_c (F5) |
| RC04 | Any one of: (i) s_policy,max exceeds the design limit of the parameter set (2^24 for the S36 sets [C67], 2^64 for the FIPS 205 sets [C37]); (ii) s_policy,max > the largest s with K·ε_F(s) ≤ 2^(−λ_c) (K = 1 reproduces the table in [B04]; for K > 1 use the conservative factor of F3, a bound in expectation over signer randomness, unless a sharper bound is derived); (iii) the design cannot technically guarantee s ≤ limit (S36 §3). | REJECT the parameter set (or the use case) | [B04], [B09]; F07; S36 §3 |
| RC05 | A stateful path has no demonstrated restore/rollback safety or no safe stateless fallback. | HOLD; REJECT the stateful path if no fallback | C18, C24; R07 |
| RC06 | ILL(Q_tot) ≥ 1, i.e. under the Θ = 1 reading the proof gives no guarantee below the declared budget, and no independent argument covers the gap. | HOLD (no level claim may rest on the proof; REJECT only if a derived bound shows the same) | [B05], [B08]: Q*_ill = 2^56.25 – 2^57.83 for n = 128 (ILL) |
| RC07 | A level claim holds only below a depth cap that is not stated as an assumption, or a hash of size n claims protection against a class where [B03] gives p_req = 1. | REJECT the claim (conditional acceptance only with the cap written as an assumption) | [B03]: n = 128 at D = 2^96 needs 1 machine |
| RC08 | The argument uses a conjectured property (S30: SM-DSPR, SM-PRE, ITSR) without an independent cryptanalysis note. | HOLD | S30 Table 1 [C41] |
| RC09 | Hash calls lack a per-key public parameter or a position tweak, and the T-gain cost at the declared T is below λ. | REJECT | [B03] part B; F12 |
| RC10 | A parameter table cannot be reproduced, or its generator script is unpinned or unlicensed. | HOLD | U2 |
| RC11 | A claim that a design protects an output against A-QC, where, before the spend, the public key or commitment preimage is revealed **and** that exposure reveals an EC key or leaves an EC authorization path usable for the output (LE class, §2.5). | REJECT the claim | C01; §2.5. Not triggered by the exposure of a key whose only authorization path is post-quantum: that case falls under F3–F5. |
| RC12 | Use of ideal Grover energy or query counts as an engineering estimate, or a Q-day date as an input. | REJECT the claim | Non-assumptions |
| RC13 | Any critical unresolved finding or ambiguous consensus rule. | HOLD (block) | security/README |

### 6.1 Worked example (synthetic, no level chosen)

From [B04] (K = 1): the largest log2 of signatures per key keeping ε_F ≤ 2^(−λ), for the three transcribed sets. Only the ε_F condition (ii) of RC04 is read from this table; condition (i), the design limit of the set, is applied separately below:

| Set | λ = 80 | λ = 96 | λ = 112 | λ = 128 |
|---|---|---|---|---|
| 128s (design 2^64) | ≥ 64 (grid cap) | ≥ 64 | ≥ 64 | ≥ 64 |
| 128f (design 2^64) | ≥ 64 | ≥ 64 | ≥ 64 | ≥ 64 |
| 128-24 (S36 limit 2^24; entries above 2^24 are outside S36) | 32.66 | 29.99 | 27.25 | 24.14 |

A policy of 2^30 signatures per key with the 128-24 set is **not an acceptable policy for any λ in the table**. S36 §3 requires at most 2^24 signatures per key [C67]; 2^30 exceeds that limit by a factor 2^6 = 64, so it fails condition (i) of RC04 whatever the value of ε_F. The ε_F condition alone would give thresholds of 32.66, 29.99, 27.25 and 24.14 for λ = 80…128; the 95.9-bit value at 2^30 ([B04]) is kept only to show how fast the few-time property degrades beyond the limit, not as an option. A policy of at most 2^24 per key passes conditions (i) and (ii) for K = 1 with the 128-24 set at every λ of the table (the λ = 128 threshold 2^24.14 lies above 2^24); condition (iii), enforcement, is a policy question that this report does not settle. For K > 1 keys the conservative factor costs log2 K bits: at K = 2^30 the 128-24 set at 2^24 signatures has 128.6 − 30 = 98.6 bits, so λ = 112 and λ = 128 fail under that conservative bound and λ = 80 and 96 pass [D, B04 arithmetic]. The 128s set has design limit 2^64, so a policy of 2^30 signatures per key passes (i) and (ii) for K = 1 at every λ shown (133.7 bits at 2^64, [B04]); its signatures are 7 856 bytes against 3 856 bytes [B01]. Which row applies is a decision for the maintainers, not made here. For the quantum side the same table, in iteration terms, halves the exponent (F3) and is then limited by the machine counts of [B03].

### 6.2 Criteria from ADR 0002

[ADR 0002](../docs/decisions/0002-verification-first.md) (accepted) requires every evaluation to include the criteria below. This subsection reads the budgets of §3 and the rules RC01–RC13 against them. It records facts held in this repository and open questions. It adds no verdict code, chooses no primitive, security level or migration policy, and evaluates no candidate.

| Criterion | Recorded in this repository, as it bears on the budgets and reject criteria | Open question |
|---|---|---|
| Self-custody (keep and spend alone) | RC04 (iii) requires a technical guarantee that s ≤ limit. S36 §3 asks the assessment to cover devices sharing the key, signing speed, frequency and lifespan [C67]. S03 lists reasons to sign more than once under one key [C74]. For stateful paths, reuse of a state counter enables forgery [C18] (RC05). No non-hardened derivation was found for hash-based schemes [C12]. | Can a holder acting alone, with several devices and restored backups, guarantee the limit of RC04 (iii) or the state safety of RC05 without a third party? Nothing pinned or tested here shows it (R07). |
| Censorship resistance | The short-exposure window ω depends on fees and congestion; 600 s is a nominal block interval, not a bound (F09, §2.5, [C05]). The draft BIP 361 would disallow sends to quantum-vulnerable address types and later restrict ECDSA/Schnorr spends [C05, C06]. | The budgets take ω as a parameter and model no miner that delays a transaction (T9 is out of scope, §7). How long ω can be made, and what follows for a spender, is not analysed. |
| No control point or allowlist | No function F1–F9 and no rule RC01–RC13 takes a trusted setup, a privileged key, a third-party service or an allowlist as an input. RC04 (iii) does not say who enforces the signature limit. | If the enforcement of s_max or of a signer state relied on a co-signer, a counter service or a vendor, would that be a control point? No rule in §6 rejects it today. |
| Fungibility | No budget in this report measures it. The draft BIP 361 would apply different rules to legacy and post-quantum outputs after set block heights [C05]. A reply reported in S07 says that one proposed design for legacy coins can force their holders to reveal themselves [C83]. | What is the effect on fungibility of rules that treat output types differently, or of coins taken by a quantum attacker? No pinned source analyses it. |
| Cost of a full node on ordinary hardware | The complete per-input witness of the R04 fixture is 7 897 bytes (SHA2-128s) and 17 129 bytes (SHA2-128f) [C103]; the layout is illustrative. [R04](R04-slh-dsa-baseline.md) measured median verification times of 0.490 ms and 1.656 ms for these two sets on one host, with no worst case [C104]. Signature size depends on the set that the budgets lead to: 3 856 bytes (128-24), 7 856 (128s), 16 224 (192s), 49 856 (256f) [B01]. Leaving a 2^24-limit set (RC04) or taking a larger n (RC07) can therefore enlarge every input. | Worst-case block validation time, bandwidth, storage and initial synchronisation on ordinary hardware are not measured, and neither are witnesses or verification times for the other sets. RC01–RC13 contain no resource-cost rule; whether one is needed, and with what threshold, is open (gate G3 asks for strict resource bounds). |

**Unmigrated coins without the holder's consent (open question).** ADR 0002 names the refusal of any confiscation or freeze without consent as a criterion and records that the question is open. The arguments held in the pinned sources are listed below without a conclusion.

- *For restricting legacy spends* (draft BIP 361, [C82]): outputs with exposed public keys could be taken by an attacker with a sufficiently powerful quantum computer; a rule that leaves them open hands them to whoever has that capability first; coins that never migrate stay unspendable and reduce supply; if rescue protocols covered most of the supply, the restriction would be "at most mildly confiscatory".
- *Against, or limiting that case:* a reply reported in S07 holds that auctioning vulnerable coins without the owner's consent has confiscated them (it concerns another design) [C83]; a recovery rule that requires "essential" secrets destroys some coins, and one that accepts "accidental" secrets lets some be stolen [C35]; BIP 361 itself says that the coverage of rescue protocols "remains to be seen" and that none is currently believed possible for P2PK outputs [C84].
- *Gap:* no pinned primary source sets out the case for leaving legacy spends unrestricted. Pinning one is needed before the two sides can be compared.

For this question the budgets give only the resource side of an attack on an exposed EC key (F6, [C64, C75]), with the rate r and the number of machines p left free. They do not predict when such a machine exists (RC12) and do not decide what should happen to the coins.

## 7. Limitations and next blockers

1. **Not independently reviewed.** AI sessions of a single model wrote the report and its corrections; the PR waits for an independent review (other provider and model family), then the project merge process (see the [charter](../docs/CHARTER.md)). A human cryptographer must check the reconstructed formulas (UR02-3).
2. **Formula transcription.** ε_F (S03 §13.2, S30 Table 1 "X") and the proof-bound forms were read from text with lost glyphs and then checked on rendered page images. S03 p.32 prints the requirement as 2^(−λ) ≤ Σ_{r=1..q_s}(…); B04 and RC04 use the opposite direction, Σ ≤ 2^(−λ), a ceiling on a success probability. That is this report's interpretation of the printed formula, not the printed direction (UR02-11, C51). It is consistent with the design values of B04: the computed sums 2^(−133.7), 2^(−131.4) and 2^(−128.6) satisfy Σ ≤ 2^(−128) and do not satisfy the printed 2^(−128) ≤ Σ. This supports the reading of the summand and the direction, but does not prove them.
3. **Θ-constants.** S30 Table 1 gives only Θ-forms (and the printed 12 for PRF and SM-UD). Every value in §3–§6 that uses them (the ILL values of F4, B05, B07-A and B08) sets the unstated constants to 1. Those values are illustrative: they are not proof bounds, and they do not locate the point at which a guarantee stops. A derivation with constants, assumptions and a query budget per game is open (UR02-3).
4. **No result here is a security claim.** Every KA row is a generic estimate; the best attack on a concrete scheme may be better or worse.
5. **Out of scope:** collision targets TG3 (UR02-4), Lightning and mining (T9), SNARK or MPC-in-the-head candidates (no pinned bound), lattice schemes (S11 not pinned), classical multi-target ECDLP gain (UR02-5), batch Shor speed-ups (UR02-6).
6. **Retrieval.** All new sources were retrieved through the Internet Archive, not from origins (UR02-1).

**Unresolved items (UR02-n).**

| ID | Item | Next step |
|---|---|---|
| UR02-1 | S30–S36 are pinned to archive captures; the origin copies were not compared (the origin ePrint, arXiv and NIST hosts were not fetched). Same item as US02-1 in [SOURCES.md](../research/SOURCES.md). | A human compares hashes from the origins. |
| UR02-2 | S03 p.31 prints "about 10 bits" for QROM bounds that "have factors up to 32" (the numeral 32, checked on the page image; it is not a lost exponent). The text read does not show how 10 bits follow. The 7.75 bits of B05 is an illustrative Θ = 1 constant (ILL). No link between the two figures is established (N10). | Read the cited bounds ([21], [22] in S03) and the S03 companion scripts (U2). |
| UR02-3 | The reading of S30 Table 1 (Θ forms, X) and Lemma 3 (12q/√2^n, independent of the number of targets p as extracted), and the constants and per-game query budgets needed to turn an ILL value into a proof bound. | A cryptographer derives the bound from the PDF and the proof. |
| UR02-4 | Collision-resistance targets (script and Merkle commitments chosen by the adversary) are not budgeted. | R03/R05. |
| UR02-5 | Classical multi-target ECDLP gain for K exposed keys is not covered by a pinned source. | Pin a source before using any number. |
| UR02-6 | Whether Shor can be batched over K keys is not covered by a pinned source. | Literature pin. |
| UR02-7 | A3 (no quantum signing queries) rests on a design argument and S31 §4.A.4. | Expert confirmation. |
| UR02-8 | SP 800-230 is an Initial Public Draft in S36; its later status is unknown (no later capture found; absence of a capture is not proof of absence). | Check NIST before relying on it. |
| UR02-9 | Q_tot = Q_q + Q_c (F5) is a conservative accounting. Whether a tighter mixed bound that separates classical evaluations exists is open. | A cryptographer. |
| UR02-10 | No pinned source converts between Toffoli depth, S33 mesh steps and S34 surface-code cycles (AS-mesh, §5). | Pin a source or a derivation before using depth-capped mesh entries or comparing S34 with a depth cap D. |
| UR02-11 | Direction of the S03 §13.2 inequality: printed 2^(−λ) ≤ Σ, used here as Σ ≤ 2^(−λ) (C51). | Ask the authors, or check the S03 companion scripts (U2). |

## 8. Source notes for the extracted-text defect (N9)

| Place | What was read | How it was reconstructed | Cross-check |
|---|---|---|---|
| S30 Table 1 p.22 | SM-TCR/DSPR/PRE: "Θ((q+1)²/2^n)"; PRF and SM-UD: "Θ(12q/√2^n)" | Raw extraction (not layout mode) kept the radical for PRF/SM-UD | Lemma 3 p.24 text: "≤ 12q/√2^n" |
| S30 Thm 3 p.20 | the sum of terms and the q_i definitions | direct text | term count: 2 PRF, w·SM-UD, 7 SM-TCR, 1 SM-PRE, 1 SM-DSPR, ITSR |
| S31 p.17–18 | "2^40", "2^64", "2^96", "2^170/MAXDEPTH", "2^143" | superscripts lost ("240", "264") | S03 p.29 quotes MAXDEPTH = 2^64 and the prose "a year / a decade / a millennium" |
| S33 Fig. 1.4 p.5 | "N/p", "N/pt^{1/2}" | square roots over whole fractions lost | §2 p.6: s ≈ √(N/(p·t^{3/2})) steps of cost √t give √(N/(p√t)) |
| S36 p.1–3 | "224" | read as 2^24 | the set names "-24" and the recomputed signature sizes [B01]. S36 §3 lines 205–214 ("no more than 224 signatures") are the strict limit used in RC04. |
| S03 p.31–32 | Text extraction: "factors up to 32" and the §13.2 inequality | Rendered page images of the pinned PDF, read visually (fix round 1) | p.31 prints the ordinary numeral 32 (no lost exponent); p.32 prints 2^(−λ) ≤ Σ …, see C50, C51 |
| S33 §2 p.6 | "t small parallel processors", "p/t parallel copies" | Rendered page image, read visually (fix round 1) | the construction runs p/t instances of t processors, so p ≥ t (C78) |

## 9. Reproduction notes

Retrieval commands, archive URLs and hashes for S30–S36 are in [SOURCES.md](../research/SOURCES.md). The claim rows C40–C84 are in [CLAIMS.md](../research/CLAIMS.md). Commands B01–B09 are self-contained; running each in a fresh shell reproduces the blocks above.
