# R02 — Threat-model review and aggregate security budgets

| Field | Value |
|---|---|
| Task | R02, issue #2 (roadmap: [ROADMAP](../docs/ROADMAP.md)); depends on R01 (done) |
| Author model | claude-sonnet-5-5 (AI research agent, one session) |
| Date | 2026-12-06 |
| Status | **Draft. Not independently reviewed.** The acceptance criterion "reviewed concrete security-budget report" is **not met** until an independent reviewer (other provider, other model family) and a human expert have checked it. No row of this report counts as reviewed under the [security gates](../security/README.md). |
| What this is not | Not a choice of security level (OPEN), not a choice of primitive, not a Q-day or hardware forecast, not a consensus or wallet recommendation, not a statement that any candidate is secure. |

## 0. Objective, constraints, conventions

**Objective.** Define the classical and quantum adversary models, the signing and hash-query budgets, the users, targets and time horizon; express budgets as explicit functions of users, keys, signatures per key, messages, time and hash queries; separate proof bounds from attacks; list assumptions, uncertainties and reject criteria. **Artifact:** this file, plus new sources S30–S36 in [SOURCES.md](../research/SOURCES.md) and new claims C40–C75 in [CLAIMS.md](../research/CLAIMS.md). **Constraints:** [AGENTS.md](../AGENTS.md); regtest-only, synthetic parameters only, no live chain or wallet data, no new cryptography, no consensus change. Sources S01–S08 are cited by ID and claim number and were **not** re-audited (R01 limits U1–U8 still apply). The pinned S03 and S08 PDFs were re-downloaded from their R01 archive URLs only to read further passages; their SHA-256 values equal the R01 records (`3c58f81a…`, `8ef34228…`).

**Evidence tags used in every number below.**

| Tag | Meaning |
|---|---|
| `[S##]` / `[C##]` | Value or statement read in a pinned source / claim row (location given in [CLAIMS.md](../research/CLAIMS.md)). |
| `[B##]` | Reproducible calculation in this report: formula, parameters, units, exact command, raw output. |
| `[D]` | Derived in this report from stated premises (argument given, **no source**). Needs expert check. |
| `PB` / `KA` | Proof bound (an upper bound on adversary success that a proof guarantees) / known attack or generic-attack estimate (a lower bound on what an attacker can do). They are never mixed in one column. |
| `AS` / `H` / `Q` | Assumption / hypothesis (not verified) / open question. "Unknown" is not a pass. |

**Reproduction.** Commands are written as `python3 -c '…'` (standard library only). On the Windows workstation used here `python3` is a Store stub, so the same arguments were run with `python` 3.13.3 (`python -I -c '…'`); outputs are byte-identical for the same interpreter family. Every output block below is the raw stdout of its command. Each output block was produced by running its command, and a second run of every command reproduced the block.

**Known extraction defect (N9).** The text of the pinned PDFs was read with `pdftotext`, which **drops superscripts and radical signs** in several places (S30 Table 1, S31 MAXDEPTH values, S33 Fig. 1.4, S36 "2^24"). Every exponent or radical used below was reconstructed from context and cross-checked arithmetically where possible (details in §8). A human must compare those places against the PDFs.

## 1. Review of `docs/THREAT_MODEL.md` (v0.1): gaps and proposed corrections

This section lists findings and proposed corrections. It does **not** rewrite the threat model; that is a follow-up change for maintainers.

**Keep as is.** (a) Target security level is explicitly OPEN. (b) Hash assumptions are listed separately. (c) The non-assumptions (no Q-day date, Grover's ideal cost is not an engineering estimate). (d) The evidence rule and the ban on scanning real wallets. (e) "Distinguish a proof bound from a known attack."

| ID | Where | Finding (gap, ambiguity, implicit assumption) | Evidence | Proposed correction |
|---|---|---|---|---|
| F01 | Adversary table | T1–T3 and T8 are cryptanalytic adversaries with a resource tuple; T4–T7 and T9 are implementation, operational or consensus-level threats. They share one table and one "Required analysis" column, so only the first group can be budgeted. | This report §2–§3 budget T1–T3, T8 only. | Split into (a) cryptanalytic adversaries with a mandatory resource tuple and (b) system/operational threats with their own work items (R03, R07, R09–R13). |
| F02 | T2 vs T3 | T3 ("multi-target") is not tagged classical or quantum and overlaps T2 ("quantum attacker with public-key access"). Multi-target gain differs by model: factor T classically, about √T in the quantum oracle model, less under realistic communication [S33 Fig. 1.4, C60]. | [B03] | Define T3 as a modifier (number of keys K, targets T) applied to T1 and to T2, giving T1·K and T2·K. |
| F03 | Whole model | No resource tuple is defined. Depth, width, parallelism, memory and communication appear only as "required analysis" under T2. S03 §12.3 and S31 show that the conclusion depends on them (the 128-bit preimage needs about 2^28 machines at a 2^64 depth cap but one machine at 2^96) [C47, C48, C54, B02, B03]. | S03 p.29; S31 p.17 | Make the tuple (Q_c, p_c; D, p, W, R; ω; Y) a required field of every security claim (§2.4). |
| F04 | "Security definition" | "Bits of security" is never tied to a metric. S08 states that a single number such as 128 bits is not used [C72]. S31 prices category 1 at 2^143 classical gates and 2^170/MAXDEPTH quantum gates [C56]. S34 prices a SHA-256 Grover search in surface-code cycles [C62, C63]. | S08 p.44; S31 p.18; S34 p.1 | Require every level claim to name (metric, model): query count, serial depth with p machines, or time-area. A claim given only as a query count is rejected (RC01). |
| F05 | EUF-CMA | EUF-CMA is a **single-key** game. The model asks for bounds "as functions of users, keys…" but defines no multi-key winning condition. No pinned source gives a multi-key bound for a hash-based scheme (N12). | S30 Thm 3 is single-key [C40]. | Add a multi-key game: K public keys, signing queries per key s_i, the adversary wins with a fresh-message forgery under **any** key. Until a proof exists, report the hybrid loss factor K [B07-A, D]. |
| F06 | "Distinguish classical signing queries from quantum oracle access; justify" | The justification is requested but not given. | S31 §4.A.4: NIST is "primarily concerned with attacks that use classical (rather than quantum) queries to the signing oracle" and assumes at most 2^64 chosen messages [C55]. S30 Table 1 counts quantum queries to the hash and classical queries to the challenge oracle [C41]. | Adopt A-QC (§2.3) as the baseline, record "no quantum signing queries" as assumption A3 for expert confirmation, and separate **observed** signatures (public, chain-capacity limited) from **oracle** signatures (attacker-chosen messages from a device or an L2 flow). |
| F07 | T6 vs budget | A per-key signature limit s_max is a **safety assumption enforced by wallet policy**, not by cryptography, for few-time stateless schemes. The model does not link T6 to s_max. S36 §3 says the 2^24-limit sets "must not be used" if the limit cannot be guaranteed [C67]. S03 lists six legitimate reasons to sign more than once per key (fee bump, address reuse, published address, L2, static address, proof of control) [C74]. | S36 p.3; S03 p.33–34 | Make s_max an explicit tracked parameter with a named enforcement mechanism. Reject sets where the policy maximum exceeds the table in [B04] (RC04). |
| F08 | EUF-CMA vs state | The EUF-CMA game assumes the signer runs the algorithm correctly. State reuse by a stateful scheme (rollback, clone, concurrent signers) is outside the game, yet breaks security [C18, C24]. | S04 "Drawbacks" | Add an explicit state-fault game or declare it out of model and route it to R07 with a blocking gate (RC05). |
| F09 | "short and long exposure" | Used in T2, never defined. The short-exposure window ω is a random variable set by fees and congestion. The 600 s in [C05] is the nominal block interval, not a bound. A fixed window also hides RBF replacement (T6). | S02 Phase table [C05]; S01 [C01] | Define LE and SE by what is public and from when (§2.5). Carry ω as a distribution or a worst-case value, never as 600 s. |
| F10 | Time horizon | There is no horizon Y, no harvest model, and no representation of adversary growth. Observed signatures are public and only grow (`s_i` is monotone), and offline attacks can start at the first observation (harvest-now, forge-later). | S03 p.33 [C11] | Add Y and adversary **budget classes** instead of dates (§2.6): "class X is assumed unreachable during Y" is a maintainer-owned assumption, and bounds are reported for every class. |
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
| Q = p·I | total quantum oracle queries | queries |
| r | logical Toffoli-depth rate of one machine (free parameter, **not** a forecast) | gates/s |
| ω, Y | exposure window of a revealed key; horizon | s; years |

### 2.2 A-C: classical adversary (T1, T3)

Knows all K public keys and every signature already published. May obtain signatures from a classical signing oracle (a device or an L2 flow) on messages of its choice, at most s_i per key i. Evaluates the hash classically Q_c times on p_c processors. Wins by a fresh-message forgery under any key (multi-key game, F05) or by a preimage of any of T commitments.

### 2.3 A-QC: quantum adversary, classical signing queries (T2, T3); baseline model

As A-C, plus a quantum computer that evaluates the **public** hash function in superposition (quantum-accessible random oracle model, QROM) with resource tuple (D, p, W, R). Signing queries stay **classical** [S31 §4.A.4, C55]; S30's bounds use exactly this split (quantum queries to the hash, classical queries to the challenge oracle) [S30 Table 1 caption, C41]. Parallel machines are modelled as independent unless noted: for unstructured search, S ≥ 1 machines of depth T search at most O(S·T²) elements, and nothing better than disjoint partitioning is possible [S32 p.2, C57; S03 §12.3 p.29, C48]. For Shor, resources are [S35] (n = 256: 2330 logical qubits, Toffoli depth 1.16·10^11) [C64]. Shor is run **once per exposed key**; no multi-key speed-up is known in the pinned sources (UR02-6).

### 2.4 A-QQ: quantum signing queries (out of baseline)

The signing oracle is queried in superposition. It would need a device that signs a quantum state of messages. Signatures here are produced by classical devices and published classically, so the baseline excludes it (assumption A3). This is a design argument, not a theorem. S31 §4.A.4 supports focusing on classical queries [C55]. The exclusion needs expert confirmation (UR02-7).

**Required tuple for any claim:** (Q_c, p_c; D, p, W, R; ω; Y) plus the metric and the oracle model (F03, F04).

### 2.5 Exposure classes and targets

| Class | Definition (proposed) | Quantum attack | Time available |
|---|---|---|---|
| LE (long exposure) | The public key, or a preimage of the commitment, is known to the adversary before the owner decides to spend. | Shor against the key | up to Y (harvest-now, forge-later) |
| SE (short exposure) | The key is revealed only inside a spend, so the adversary has the window ω between first broadcast and confirmation. | Shor within ω | ω (random; not 600 s) |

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
| F2 | Quantum preimage, T targets, p machines. Oracle/free-communication model: I ≈ (π/4)·√(2^n/(p·T)) iterations per machine. Mesh model with realistic communication: steps ≈ √(2^n/(p·√T)), **exponents only**, constants suppressed. Depth = I·Ci ≤ D, hence p_req = (π/4)²·2^n/(T·I²) when I < (π/4)√(2^n/T). | KA (generic) | S03 §12.1 p.28; S32 [C57]; S33 §1.5, Fig. 1.4, §2 [C60] |
| F3 | Few-time (subset-resilience) term per hash trial, for h, k, t = 2^a: ε_F(s) = Σ_{γ=1..s} C(s,γ)·2^(−hγ)·(1−2^(−h))^(s−γ)·(1−(1−1/t)^γ)^k. Classical grinding: success ≤ min(1, Q_c·ε_F(s_max)). Quantum: ≲ p·(I+1)²·ε_F(s_max). The attacker targets the key with the **largest** s_i; K enters only through the distribution of s_i. | KA (generic; property conjectured) | S03 §13.2 p.32 [C51]; S30 Table 1, ITSR "conjectured" [C41, C45] |
| F4 | Quantum proof bound, single key: PB(Q) = 12·(w+2)·Q/2^(n/2) + 9·(Q+1)²/2^n + (Q+1)²·ε_F(s). The linear part comes from PRF×2 and w×SM-UD; the quadratic part from 7 SM-TCR, 1 SM-PRE and 1 SM-DSPR terms (Thm 3) with Θ-constants set to 1. **Multi-key (hybrid): K·PB(Q).** | PB (single key); D (factor K) | S30 Thm 3 p.20, Table 1 p.22 [C40–C42]; hybrid argument [D] |
| F5 | Depth-limited quantum budget: total queries Q = p·D/Ci. The proof side (F4) is expressed in total queries and cannot use the depth cap. | PB/KA | S30; S03 §12.3 |
| F6 | Shor on one exposed key: time = depth/r with depth = 1.16·10^11 Toffoli depth, 2330 logical qubits (n = 256). Needed rate to fit a window ω: r ≥ depth/ω. K keys on p machines: time = K·depth/(p·r). | KA (resource estimate) | S35 Table 2 [C64, C65]; S03 p.28 [C49] |
| F7 | Signing-oracle throughput: s_attainable = ρ·N_dev·T_access (ρ = signatures per second per device). Reference rate: 2^40 signatures in about 55 years on one core ⇒ ρ ≈ 633/s. | KA | S03 p.35 [C10] |
| F8 | Observed (on-chain) signatures: S_chain ≤ 2^35 per 200 years at 3 KB per signature without a block-size change. | conditional | S03 p.33 [C11] |
| F9 | System: ε_sys ≤ min(1, ε_TG1 + ε_TG2 + ε_TG4), with horizon entering through s_i(Y) = min(s_policy, ρ·Y), K(Y) (keys revealed so far), the adversary resource R(Y) of the chosen class, and ω. Shared-hash consumers (F14) add their terms. | D (union bound) | — |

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

[B03] part A gives the machines needed for a single target under each cap, for four hash sizes (the sizes are a grid, not a recommendation). Part B gives multi-target costs without per-target tweaks (F1, F2). **Part B uses asymptotic exponents with suppressed constants [S33 §1.6]; do not read the third decimal.**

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
print("B) t targets, no per-target tweak. log2 cost to reach success ~1/2 (exponents only, constants suppressed, S33 s1.6)")
print("  n  log2t | classical_queries | quantum_iter(oracle, M=t) | quantum_steps(p=1,mesh) | log2 p_req D=2^64 free/mesh | D=2^96 free/mesh")
for n in (128,160,256):
    for lt in (0,20,25,30):
        cl=n-1-lt; qo=n/2-lt/2; qm=n/2-lt/4
        out=[]
        for e in (64,96):
            I=L(2**e/Ci)
            out.append("%.1f/%.1f"%(max(0,n-lt-2*I),max(0,n-lt/2-2*I)))
        print(f"  {n:3d} {lt:4d} | {cl:17.1f} | {qo:25.1f} | {qm:23.2f} | {out[0]:>27} | {out[1]:>17}")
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
B) t targets, no per-target tweak. log2 cost to reach success ~1/2 (exponents only, constants suppressed, S33 s1.6)
  n  log2t | classical_queries | quantum_iter(oracle, M=t) | quantum_steps(p=1,mesh) | log2 p_req D=2^64 free/mesh | D=2^96 free/mesh
  128    0 |             127.0 |                      64.0 |                   64.00 |                   28.7/28.7 |           0.0/0.0
  128   20 |             107.0 |                      54.0 |                   59.00 |                    8.7/18.7 |           0.0/0.0
  128   25 |             102.0 |                      51.5 |                   57.75 |                    3.7/16.2 |           0.0/0.0
  128   30 |              97.0 |                      49.0 |                   56.50 |                    0.0/13.7 |           0.0/0.0
  160    0 |             159.0 |                      80.0 |                   80.00 |                   60.7/60.7 |           0.0/0.0
  160   20 |             139.0 |                      70.0 |                   75.00 |                   40.7/50.7 |           0.0/0.0
  160   25 |             134.0 |                      67.5 |                   73.75 |                   35.7/48.2 |           0.0/0.0
  160   30 |             129.0 |                      65.0 |                   72.50 |                   30.7/45.7 |           0.0/0.0
  256    0 |             255.0 |                     128.0 |                  128.00 |                 156.7/156.7 |         92.7/92.7
  256   20 |             235.0 |                     118.0 |                  123.00 |                 136.7/146.7 |         72.7/82.7
  256   25 |             230.0 |                     115.5 |                  121.75 |                 131.7/144.2 |         67.7/80.2
  256   30 |             225.0 |                     113.0 |                  120.50 |                 126.7/141.7 |         62.7/77.7
```

*Reading.* (1) At a 2^96 cap an n = 128 hash is searched by **one** machine of depth 2^78.0 [B02]. Level-1-sized hashes are protected against that class only by the assumption that the class is unreachable, not by cost. (2) At a 2^64 cap, 2^28.05 machines are needed (n = 128); each extra 32 bits of n multiplies it by 2^32. (3) Multi-target without tweaks lowers the quantum iteration exponent from n/2 to n/2 − log2(T)/2 (oracle model) or n/2 − log2(T)/4 (mesh), so T = 2^25 costs 12.5 bits (oracle) or 6.25 bits (mesh) in iterations, and 25 bits classically. With per-target tweaks the loss is absent [C44, C53, F12, D].

### 3.3 Few-time term and signing budget (F3, F7, F8) — [B04]

ε_F is the probability that one fresh message hash lands on a key's already-used leaf and has all k FORS indices among revealed ones, averaged over signer randomness. Parameters are h, k, a from S08 Table 2 (128s: h=63, k=14, a=12; 128f: h=66, k=33, a=6) and S36 Table 1 (128-24: h=22, k=6, a=24). The formula is S03 §13.2 [C51]. The values are generic-attack estimates for a **conjectured** property [S30 Table 1, ITSR].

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

*Reading.* At the design limits the formula gives 133.7 bits (128s at 2^64), 131.4 bits (128f at 2^64) and 128.6 bits (128-24 at 2^24): each is at least 128, and the last gives a λ = 128 threshold of 2^24.14, 0.14 above its limit of 2^24. This is what the source's design rule predicts, so the transcription is consistent (it is **not** a proof of the formula). Beyond the limit the 128-24 set degrades fast: 95.9 bits at 2^30 (6 bits over the limit cost 32.7 bits) and 36.1 bits at 2^40 (mean-field value for mean occupancy above 2^16). The "largest log2 q_s" rows are the maximum signatures per key that keep ε_F ≤ 2^(−λ); for 128s and 128f the cap of the grid (2^64, the design limit) is reached for every λ ≤ 128. For classical grinding the cost is about 2^bits trials; for quantum grinding about 2^(bits/2) iterations, with parallelism limited as in F2.

Signing-oracle throughput (F7), capacity (F8) and the multi-key hybrid loss (F4) are in [B07].

**Command [B07]**

```sh
python3 -c '
import math
L=math.log2
print("A) hybrid/union loss when forging ANY of K keys is bounded via single-key bound (derived, no source): bound_K = K * bound_1")
q1=64-L(12*18)   # n=128,w=16 vacuity point from B05
for lk in (0,20,25,30):
    print(f"  K=2^{lk}: loss {lk} bits; vacuity point q*_K = 2^{q1-lk:.2f} (n=128,w=16)")
print("B) signing-oracle throughput (S03 p.35: 2^40 signatures ~ 55 years on one 4.5 GHz core)")
yr=365.25*86400; rate=2**40/(55*yr)
print("  implied rate %.1f signatures/s;  2^40 sigs at that rate: %.1f yr"%(rate,2**40/rate/yr))
for e in (24,30,35,64):
    s=2**e/rate
    print(f"  2^{e} signatures: {s:.3g} s = {s/3600:.3g} h = {s/86400/365.25:.3g} yr on one such core (rate from a different parameter set: indicative only)")
print("C) on-chain observation capacity (S03 p.33, conditional on block size and 3 KB signatures): 2^35 per 200 yr ->",
      "2^%.2f per year (S03: 2^27 per year)"%L(2**35/200))
print("D) NIST MAXDEPTH units (S31): 2^40 ~ a year, 2^64 ~ a decade, 2^96 ~ a millennium; ratios of the caps: 2^24, 2^32")
'
```

**Raw output**

```text
A) hybrid/union loss when forging ANY of K keys is bounded via single-key bound (derived, no source): bound_K = K * bound_1
  K=2^0: loss 0 bits; vacuity point q*_K = 2^56.25 (n=128,w=16)
  K=2^20: loss 20 bits; vacuity point q*_K = 2^36.25 (n=128,w=16)
  K=2^25: loss 25 bits; vacuity point q*_K = 2^31.25 (n=128,w=16)
  K=2^30: loss 30 bits; vacuity point q*_K = 2^26.25 (n=128,w=16)
B) signing-oracle throughput (S03 p.35: 2^40 signatures ~ 55 years on one 4.5 GHz core)
  implied rate 633.5 signatures/s;  2^40 sigs at that rate: 55.0 yr
  2^24 signatures: 2.65e+04 s = 7.36 h = 0.000839 yr on one such core (rate from a different parameter set: indicative only)
  2^30 signatures: 1.69e+06 s = 471 h = 0.0537 yr on one such core (rate from a different parameter set: indicative only)
  2^35 signatures: 5.42e+07 s = 1.51e+04 h = 1.72 yr on one such core (rate from a different parameter set: indicative only)
  2^64 signatures: 2.91e+16 s = 8.09e+12 h = 9.23e+08 yr on one such core (rate from a different parameter set: indicative only)
C) on-chain observation capacity (S03 p.33, conditional on block size and 3 KB signatures): 2^35 per 200 yr -> 2^27.36 per year (S03: 2^27 per year)
D) NIST MAXDEPTH units (S31): 2^40 ~ a year, 2^64 ~ a decade, 2^96 ~ a millennium; ratios of the caps: 2^24, 2^32
```

*Reading.* (A) A hybrid reduction to the single-key theorem multiplies the bound by K, so at K = 2^25 the proof guarantee for n = 128, w = 16 stops at Q = 2^31.25 total quantum queries instead of 2^56.25 [D]. No pinned source gives a tighter multi-key proof (N12). (B) The 55-year figure is S03's [C10]; the shorter times for 2^24 and 2^30 use the same rate on a different parameter set and are **indicative only**. They show that an attacker with a signing oracle needs hours to months, not centuries, to exhaust a 2^24–2^30 budget on one core. That is why the limit must be enforced by policy (F07, RC04). (C) The on-chain figure bounds **observed** signatures only; it does not bound oracle signatures.

## 4. Proof bound vs known attack

| Quantity | Proof bound (PB) | Known attack / generic estimate (KA) | Tightness loss | Documented in |
|---|---|---|---|---|
| Quantum SM-UD / PRF at n = 128 | Advantage ≤ 12·Q/2^(n/2) [C42]; vacuous at Q* = 2^56.25 (w = 16) or 2^57.83 (w = 4) [B05] | Grover preimage search, Q_KA = (π/4)·2^(n/2) = 2^63.65 with no depth cap | **5.8–7.4 bits** in total queries [B05, D]. S30 says its UD/PRF attacks match the bound only at non-negligible probability [§8, App. F] | S30 p.22, p.36 [C46]; S03 p.31 states about 10 bits [C50] |
| Same, depth cap D = 2^64 | unchanged (proof ignores depth) | Q_KA = (π/4)²·2^n/I = 2^77.7 for n = 128 | **21.4 bits** (w = 16) [B05] | [D] |
| Same, depth cap D = 2^96 | unchanged | single machine: Q_KA = 2^63.65 | 7.4 bits [B05] | [D] |
| SM-TCR | (Q+1)²/2^n, proven | same order (Grover second-preimage) | constants only | S30 Table 1 [C41] |
| SM-DSPR | (Q+1)²/2^n, **conjectured**; unconditional bound loses a factor T (number of targets) | second-preimage search | **factor T** (proof loss), unless conjecture holds | S30 p.22–23 [C43] |
| SM-PRE | (Q+1)²/2^n, based on the SM-DSPR conjecture | preimage search | factor T unconditional | S30 p.22–23 [C43] |
| ITSR (message hash) | (Q+1)²·ε_F, **conjectured** | grinding, same expression | none (same formula) | S30 Table 1 [C41] |
| K keys | K·PB(Q) by hybrid [D] | max_i ε_F(s_i) per trial (no K factor) | **factor K** (log2 K bits) | [D]; no source (N12) |
| SPHINCS+ at SLH-DSA-128 parameters | with all property bounds taken as 2^−n: about 123 bits; with QROM factors: about 10 bits lost, needs about 138-bit output | — | about 5 bits (128 → 123), about 10 bits (QROM) | S03 p.31 [C50] |
| SHRINCS (secondary) | proven 121.4–122.7 bits classical; quantum guarantee to about 2^58.0–2^59.2 hash computations; 3 unproven assumptions | stated target about 128 / 64 bits | classical 5.3–6.6 bits; quantum 4.8–6.0 bits (hand calculation: 128−122.7, 128−121.4; 64−59.2, 64−58.0) | S07 [C17, C32]; primary unpinned (U7) |
| Shor, n = 256 | none (resource estimate, not a proof) | 1.16·10^11 Toffoli depth, 2330 logical qubits [S35, B06]; S03 states 2^37 = 1.37·10^11 | — | [C49, C64] |
| Cost-model spread | — | same nominal Grover attack: 2^14.37 Toffoli depth per iteration [S03] vs 2^26.15 surface-code cycles per iteration [S34]; ratio 2^11.77 [B06] | different circuits and metrics; **not like-for-like** | [C62, C63] |

[B05] below computes the first four rows. The constant 12(w+2) with w = 16 is 216 = 2^7.75, while S03 states a loss of about 10 bits for the same family. The two figures are not reconciled (N10, UR02-2).

**Command [B05]**

```sh
python3 -c '
import math
L=math.log2
Ci=21242; g=math.pi/4
# S30 Thm 3 + Table 1: linear terms (PRF x2, w x SM-UD) = 12*(w+2)*Q/2^(n/2), Q = total quantum queries
rows=[("128s",128,16),("128-24",128,4),("192s",192,16),("192-24",192,8),("256s",256,16),("256-24",256,4)]
print("Proof side (S30): linear term PB(Q)=12*(w+2)*Q/2^(n/2) is >=1 (vacuous) at Q* = 2^(n/2)/(12(w+2)) total quantum queries")
print("Attack side (generic Grover search, S03 s12 / S32 / S33 s2): total queries Q_KA = (pi/4)*2^(n/2) with no depth cap;")
print("with per-machine Toffoli-depth cap D (I=D/Ci iterations): Q_KA = (pi/4)^2 * 2^n / I when I < (pi/4)*2^(n/2)")
print("gap = log2(Q_KA/Q*) = how many bits the best generic search stays above the point where the proof stops")
print("set      n   w | log2 Q* | gap no cap | gap D=2^40 | gap D=2^64 | gap D=2^96")
for nm,n,w in rows:
    qs=n/2-L(12*(w+2)); out=[]
    out.append(L(g)+n/2-qs)
    for e in (40,64,96):
        I=2**e/Ci
        qka=g*2**(n/2) if I>=g*2**(n/2) else g*g*2**n/I
        out.append(L(qka)-qs)
    print(f"{nm:8s}{n:3d}{w:4d} | {qs:7.2f} | {out[0]:10.2f} | {out[1]:11.2f} | {out[2]:10.2f} | {out[3]:10.2f}")
print("cross-check vs S07/C32 (quantum guarantee stops at about 2^58.0-2^59.2 hash computations): log2 Q* for n=128, w=4 and w=16 ->",
      "%.2f and %.2f"%(64-L(12*6),64-L(12*18)))
print("constant factor alone: log2(12*(w+2)) for w=16 is %.2f bits (S03 s13 states a loss of about 10 bits)"%L(12*18))
'
```

**Raw output**

```text
Proof side (S30): linear term PB(Q)=12*(w+2)*Q/2^(n/2) is >=1 (vacuous) at Q* = 2^(n/2)/(12(w+2)) total quantum queries
Attack side (generic Grover search, S03 s12 / S32 / S33 s2): total queries Q_KA = (pi/4)*2^(n/2) with no depth cap;
with per-machine Toffoli-depth cap D (I=D/Ci iterations): Q_KA = (pi/4)^2 * 2^n / I when I < (pi/4)*2^(n/2)
gap = log2(Q_KA/Q*) = how many bits the best generic search stays above the point where the proof stops
set      n   w | log2 Q* | gap no cap | gap D=2^40 | gap D=2^64 | gap D=2^96
128s    128  16 |   56.25 |       7.41 |       45.43 |      21.43 |       7.41
128-24  128   4 |   57.83 |       5.82 |       43.85 |      19.85 |       5.82
192s    192  16 |   88.25 |       7.41 |       77.43 |      53.43 |      21.43
192-24  192   8 |   89.09 |       6.56 |       76.58 |      52.58 |      20.58
256s    256  16 |  120.25 |       7.41 |      109.43 |      85.43 |      53.43
256-24  256   4 |  121.83 |       5.82 |      107.85 |      83.85 |      51.85
cross-check vs S07/C32 (quantum guarantee stops at about 2^58.0-2^59.2 hash computations): log2 Q* for n=128, w=4 and w=16 -> 57.83 and 56.25
constant factor alone: log2(12*(w+2)) for w=16 is 7.75 bits (S03 s13 states a loss of about 10 bits)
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

| Quantity | Range or spread (source) | Effect |
|---|---|---|
| Cost of one Grover iteration | 2^14.37 Toffoli depth [S03] vs 2^26.15 surface-code cycles [S34 derived, B06]; ratio 2^11.77 | p_req ∝ Ci², so a 2^11.77 larger Ci multiplies every depth-capped p_req of [B03] by up to 2^23.5 |
| Depth cap D | 2^40 to 2^96 [S31] (a 2^56 spread; sets the class) | p_req ranges from 2^204.1 machines (n = 256, D = 2^40) to one machine (n = 128, D = 2^96) [B03] |
| Proof loss, level 1 | 7.75 bits (constant of the linear term, [B05]) to about 10 bits [S03 p.31] | Whether n = 128 or 138 bits is needed |
| SHRINCS proven margin | classical 5.3–6.6 bits, quantum 4.8–6.0 bits below target [S07] | The stated target exceeds the proven bound [C17] |
| Shor depth | 1.16·10^11 [S35] vs 2^37 = 1.37·10^11 [S03] | 18 % spread; later literature unpinned (N13) |
| Multi-target gain | exponent −log2(T)/2 (oracle) to −log2(T)/4 (mesh) [S33] | 12.5 to 6.25 bits at T = 2^25 for n/2 |

R01 limits that propagate: **U1** (S03 PDF pinned through an archive copy, live PDF not compared), **U2** (companion parameter scripts unpinned and without a licence, so S03's parameter tables were not reproduced; this report reproduces the formula only), **U7** (SHRINCS Security-Analysis and SP 800-230 were unpinned in R01; SP 800-230 is now S36, SHRINCS analysis remains unpinned).

## 6. Reject criteria

Verdicts: **REJECT** drops the claim, parameter set or candidate. **HOLD** means unknown or unresolved and is not a pass; it blocks gate G2 per [security/README](../security/README.md). **CONTINUE** means only "enter the next analysis"; it never means secure. λ_c, λ_q, D, p and Y are **maintainer inputs (target level is OPEN)**; each rule must be evaluated for every class in §2.6.

| ID | Condition | Verdict | Check |
|---|---|---|---|
| RC01 | A security claim lacks a source ID or reproducible calculation, a parameter set, the tuple (Q_c, p_c; D, p, W, R; ω; Y), the metric, units or an uncertainty range. | REJECT the claim | F04, F16 |
| RC02 | The argument covers one key and one target at 128-bit preimage level only. | HOLD (REJECT for G2) | THREAT_MODEL §Security definition |
| RC03 | No multi-key bound, or K·PB(Q_declared) ≥ 1 for the declared K and class. | HOLD; REJECT that parameter set for that K if ≥ 1 | [B07-A]; Q_declared = p·D/Ci |
| RC04 | s_policy,max > the largest s with ε_F(s) ≤ 2^(−λ_c) (table in [B04]), or the design cannot technically guarantee s ≤ limit (S36 §3). | REJECT the parameter set (or the use case) | [B04]; F07 |
| RC05 | A stateful path has no demonstrated restore/rollback safety or no safe stateless fallback. | HOLD; REJECT the stateful path if no fallback | C18, C24; R07 |
| RC06 | PB(Q_declared) ≥ 1, i.e. the proof is vacuous below the declared budget, and no independent argument covers the gap. | HOLD (REJECT any level claim that rests on the proof) | [B05]: Q* = 2^56.25 – 2^57.83 for n = 128 |
| RC07 | A level claim holds only below a depth cap that is not stated as an assumption, or a hash of size n claims protection against a class where [B03] gives p_req = 1. | REJECT the claim (conditional acceptance only with the cap written as an assumption) | [B03]: n = 128 at D = 2^96 needs 1 machine |
| RC08 | The argument uses a conjectured property (S30: SM-DSPR, SM-PRE, ITSR) without an independent cryptanalysis note. | HOLD | S30 Table 1 [C41] |
| RC09 | Hash calls lack a per-key public parameter or a position tweak, and the T-gain cost at the declared T is below λ. | REJECT | [B03] part B; F12 |
| RC10 | A parameter table cannot be reproduced, or its generator script is unpinned or unlicensed. | HOLD | U2 |
| RC11 | Any claim that a design protects long-exposure outputs against A-QC while the public key or commitment preimage is revealed before spend. | REJECT the claim | C01; §2.5 |
| RC12 | Use of ideal Grover energy or query counts as an engineering estimate, or a Q-day date as an input. | REJECT the claim | Non-assumptions |
| RC13 | Any critical unresolved finding or ambiguous consensus rule. | HOLD (block) | security/README |

### 6.1 Worked example (synthetic, no level chosen)

From [B04]: the largest log2 of signatures per key keeping ε_F ≤ 2^(−λ), for the three transcribed sets:

| Set | λ = 80 | λ = 96 | λ = 112 | λ = 128 |
|---|---|---|---|---|
| 128s (design 2^64) | ≥ 64 (grid cap) | ≥ 64 | ≥ 64 | ≥ 64 |
| 128f (design 2^64) | ≥ 64 | ≥ 64 | ≥ 64 | ≥ 64 |
| 128-24 (limit 2^24) | 32.66 | 29.99 | 27.25 | 24.14 |

So, for example, a wallet policy that allows 2^30 signatures per key fails RC04 for the 128-24 set at every λ ≥ 96 shown but passes it at λ = 80 only. It would pass for 128s at all rows, though 128s signatures are 7 856 bytes against 3 856 bytes [B01]. Which row applies is a maintainer decision, not made here. For the quantum side the same table, in iteration terms, halves the exponent (F3) and is then limited by the machine counts of [B03].

## 7. Limitations and next blockers

1. **Not independently reviewed.** One AI session produced everything; the PR waits for an independent review (other provider and model family) and then the maintainer. A human cryptographer must check the reconstructed formulas (UR02-3).
2. **Formula transcription.** ε_F (S03 §13.2, S30 Table 1 "X") and the proof-bound constants were read from text with lost glyphs. Reproduction of the design values at 128 bits (B04) supports but does not prove the reading.
3. **Θ-constants** in S30 Table 1 are set to 1 except the explicit constants 12 and (via Lemma 3) 8; the true constants are not stated in the table.
4. **No result here is a security claim.** Every KA row is a generic estimate; the best attack on a concrete scheme may be better or worse.
5. **Out of scope:** collision targets TG3 (UR02-4), Lightning and mining (T9), SNARK or MPC-in-the-head candidates (no pinned bound), lattice schemes (S11 not pinned), classical multi-target ECDLP gain (UR02-5), batch Shor speed-ups (UR02-6).
6. **Retrieval.** All new sources were retrieved through the Internet Archive, not from origins (UR02-1).

**Unresolved items (UR02-n).**

| ID | Item | Next step |
|---|---|---|
| UR02-1 | S30–S36 are pinned to archive captures; the origin copies were not compared (the origin ePrint, arXiv and NIST hosts were not fetched). Same item as US02-1 in [SOURCES.md](../research/SOURCES.md). | A human compares hashes from the origins. |
| UR02-2 | S03's "about 10 bits" QROM loss vs 7.75 bits computed from the linear-term constant (N10); S03's text reads "factors up to 32" with the exponent glyph lost. | Read S03 p.31 and the cited bounds in the PDF. |
| UR02-3 | The reading of S30 Table 1 (Θ forms, X, constants) and Lemma 3 (12q/√2^n, independent of the number of targets p as extracted). | A cryptographer verifies against the PDF and the proof. |
| UR02-4 | Collision-resistance targets (script and Merkle commitments chosen by the adversary) are not budgeted. | R03/R05. |
| UR02-5 | Classical multi-target ECDLP gain for K exposed keys is not covered by a pinned source. | Pin a source before using any number. |
| UR02-6 | Whether Shor can be batched over K keys is not covered by a pinned source. | Literature pin. |
| UR02-7 | A3 (no quantum signing queries) rests on a design argument and S31 §4.A.4. | Expert confirmation. |
| UR02-8 | SP 800-230 is an Initial Public Draft in S36; its later status is unknown (no later capture found; absence of a capture is not proof of absence). | Check NIST before relying on it. |

## 8. Source notes for the extracted-text defect (N9)

| Place | What was read | How it was reconstructed | Cross-check |
|---|---|---|---|
| S30 Table 1 p.22 | SM-TCR/DSPR/PRE: "Θ((q+1)²/2^n)"; PRF and SM-UD: "Θ(12q/√2^n)" | Raw extraction (not layout mode) kept the radical for PRF/SM-UD | Lemma 3 p.24 text: "≤ 12q/√2^n" |
| S30 Thm 3 p.20 | the sum of terms and the q_i definitions | direct text | term count: 2 PRF, w·SM-UD, 7 SM-TCR, 1 SM-PRE, 1 SM-DSPR, ITSR |
| S31 p.17–18 | "2^40", "2^64", "2^96", "2^170/MAXDEPTH", "2^143" | superscripts lost ("240", "264") | S03 p.29 quotes MAXDEPTH = 2^64 and the prose "a year / a decade / a millennium" |
| S33 Fig. 1.4 p.5 | "N/p", "N/pt^{1/2}" | square roots over whole fractions lost | §2 p.6: s ≈ √(N/(p·t^{3/2})) steps of cost √t give √(N/(p√t)) |
| S36 p.1–3 | "224" | read as 2^24 | the set names "-24" and the recomputed signature sizes [B01] |

## 9. Reproduction notes

Retrieval commands, archive URLs and hashes for S30–S36 are in [SOURCES.md](../research/SOURCES.md). The claim rows C40–C75 are in [CLAIMS.md](../research/CLAIMS.md). Commands B01–B07 are self-contained; running each in a fresh shell reproduces the blocks above.
