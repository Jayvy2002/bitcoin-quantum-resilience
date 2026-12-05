# Roadmap and initial backlog

All tasks are OPEN except M0 scaffold. No calendar deadline, budget, assignee or security claim has been approved.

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
