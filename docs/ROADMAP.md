# Roadmap and initial backlog

No calendar deadline, budget, assignee or security claim has been approved. Live task status is tracked on GitHub issues (the initial R01–R14 backlog below is preserved verbatim; baseline issues [#1](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/1)–[#4](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/4) for R01–R04 are closed, while R05–R14 remain open).

| ID | Task / acceptance | Dependency |
|---|---|---|
| R01 | Pin S01–S08 versions, source hashes, licenses and claim log | M0 |
| R02 | Review threat model and quantify system-wide security budgets | R01 |
| R03 | Inventory Bitcoin consensus/wallet crypto dependency edges at pinned commit | R01 |
| R04 | Reproduce SLH-DSA vectors and exact benchmark commands | R01 |
| R05 | Reproduce SHRINCS draft vectors and parameter search; list unresolved assumptions | R01,R02 |
| R06 | Compare lattice and alternative hash baselines at matched budgets | R02,R04 |
| R07 | Model wallet state transitions and restore/concurrency failures | R05 |
| R08 | Evaluate candidate shortlist; record reject/accept conditions | R03–R07 |
| R09 | Specify experimental output, transcript and resource pricing | R08 |
| R10 | Build pinned Bitcoin Core regtest branch and differential test vectors | R09 |
| R11 | Run synthetic migration capacity and ownership-policy analysis | R03,R09 |
| R12 | Formalize selected proof obligations and validate model mapping | R08,R09 |
| R13 | Independent crypto/consensus review, fuzzing and benchmark reproduction | R10–R12 |
| R14 | Publish research report and unnumbered draft if gates satisfied | R13 |

Milestones: M1 evidence and baseline reproduction (R01–R06); M2 candidate and wallet safety (R07–R09); M3 isolated integration and migration (R10–R12); M4 independent validation and publication (R13–R14). A negative result is acceptable; stop any unsafe candidate. Do not promote a milestone merely because all automated checks pass.

## Build track

Tracking issue: [#40](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/40) (closed).

The build track moves toward a concrete, isolated regtest-only prototype of post-quantum transaction authorization so that witness serialization, script limits, sighash transcripts, wallet recovery, and ordinary-hardware full-node costs can be measured directly. The prototype remains strictly an experimental candidate: it selects no final cryptographic primitive, makes no security claim, introduces no new cryptography without an approved decision record, and changes no Bitcoin consensus or mainnet rules. Research and watch work continue in support. All steps are evaluated under the [charter](CHARTER.md), [ADR 0002](decisions/0002-verification-first.md) (verification-first, no appeal to authority, minimal publicly verifiable assumptions where hash-based schemes are under study, self-custody, censorship resistance, fungibility, absence of control points or allowlists, ordinary-hardware full-node cost, and open sourced documentation on unmigrated coins), and the [security gates](../security/README.md).

**Threat-model note (no calendar deadline):** Three unverified December 2026 classical sub-exponential ECDLP preprints (`S200`–`S202`; see [THREAT_MODEL.md](THREAT_MODEL.md#classical-sub-exponential-ecdlp-l12-risk)) carry distinct author and venue caveats: `S200` and `S201` (claiming `L[1/2]` bounds) self-describe as primarily AI-generated with no part yet both checked and understood by a human, whereas `S202` claims a sub-exponential `2^{O(b / (\log b)^{1/4})}` bound (not `L[1/2]`) and carries no AI-generated label; `S201` (citing large hidden constants) and `S202` (citing an estimated crossover with Pollard's rho far beyond deployed curves) each state impracticality at deployed sizes for distinct reasons, while `S200` makes no statement on concrete practicality. If the asymptotic `L[1/2]` results survive independent human review and subsequent work reduces their hidden constants, larger elliptic curves such as P-521 may not be a durable fallback and hash-based authorization would no longer be motivated solely by quantum hardware—underscoring the value of steady, verifiable regtest engineering without imposing a calendar deadline or premature primitive selection.

The four ordered build steps below span existing milestones M1–M4 without reassigning any milestone:

| Step | Goal | Linked issues | Milestone span (no reassignment) |
|---|---|---|---|
| (a) | Reference SLH-DSA verification (official vectors, differential tests, fuzzing) behind a prototype decision record | [#35](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/35) (closed; [ADR 0003](decisions/0003-regtest-prototype-scope.md), status `accepted`), [#36](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/36) (closed); builds on R04 ([#4](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/4), closed) and [#22](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/22) (closed) | Builds on M1 (R04); spans M1–M2 (`#35` and `#36` target M2; fuzzing and verification evidence also feed M4 / R13) |
| (b) | P2MR spend with a post-quantum signature on a modified regtest node, addressing `C241` (the 520-byte stack-element limit under BIP 360 `0.13.0`, verified from pinned specification text in [CLAIMS.md](../research/CLAIMS.md) and not yet executed in an interpreter) and comparing mechanisms (new leaf version, dedicated opcode, chunking, off-stack witness) | [#37](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/37) (closed; experimental specification [P2MR-PQ-REGTEST-v0.md](../protocol/P2MR-PQ-REGTEST-v0.md) and vectors), [#10](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/10) (R10; experimental regtest-only prototype on Bitcoin Core `v29.0`: [experiments/regtest_p2mr_pq/](../experiments/regtest_p2mr_pq/README.md); it executes the 520-byte element bound only for the experimental E2 leaf version and rejects `0xc0` leaves, so `C241` itself stays unexecuted), [#9](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/9) (open; R09) | Spans M2 (R09) and M3 (`#37`, R10) |
| (c) | Reproducible prototype benchmarks (witness weight, verification cost, fees) on synthetic regtest data | [#38](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/38) (open) | Targets M3 (`#38`) and supports M4 (R13 independent benchmark reproduction) |
| (d) | Non-confiscation migration plan as an alternative to the Delving #3338 Tripwire, kept separate from new output design; treatment of unmigrated coins without holder consent remains an open question documented with sourced arguments from each side | [#39](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/39) (open), [#11](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/11) (open; R11); informed by [#33](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/33) (open) and [#24](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/24) (closed) | Aligns with M3 (`#39`, R11) |

## Support and watch

- **R05** [#5](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/5) (open) and [#34](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/34) (open): SHRINCS draft reproduction and S04 pin re-check; candidate comparison supporting steps (a) and (c).
- **R06** [#6](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/6) (open): lattice and alternative hash baselines at matched budgets; supporting steps (a) and (c).
- **R07** [#7](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/7) (open): wallet state transitions, restore and concurrency failure modeling; supporting step (b) and stateful-candidate evaluation.
- **R08** [#8](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/8) (open): candidate shortlist and reject/accept conditions; supporting steps (a), (b) and (d).
- **R12** [#12](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/12) (open): proof obligations and implementation correspondence; supporting step (b) after the regtest prototype.
- **R13** [#13](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/13) (open) and **R14** [#14](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/14) (open): independent crypto/consensus review, fuzzing, benchmark reproduction, and publication if gates are satisfied (M4).
- [#17](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/17) (open), [#26](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/26) (open), and [#27](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/27) (open): remaining source gaps and editorial follow-ups from R01, R03 and R02 reviews.
- [#24](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/24) (closed) and [#33](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/33) (open): watch reports and design comparisons feeding steps (b) and (d).
