# Threat model — draft v0.1

## Assets and boundaries

Spend authorization, monetary integrity, consensus consistency, node availability, wallet recoverability and privacy. The initial scope is new on-chain output types and migration analysis. Lightning, mining, P2P transport and hardware trust are separate workstreams, not solved by a new signature.

## Adversary classes

| ID | Capability | Required analysis |
|---|---|---|
| T1 | Classical computational attacker, including AI-assisted cryptanalysis | Concrete forgery and hash-security estimates; no assumed magical AI capability |
| T2 | Fault-tolerant quantum attacker with public-key access | Shor exposure; short and long exposure; quantum-query model, depth, memory, parallelism |
| T3 | Multi-target attacker across many keys, signatures and UTXOs | Bound aggregate advantage over time; public-key and signing-query budgets |
| T4 | Malicious parameter designer or dependency maintainer | Reproducible constants, independent implementation, supply-chain review |
| T5 | Malicious miner or peer submitting pathological witnesses | Worst-case deterministic parsing, CPU, memory and bandwidth bounds |
| T6 | Compromised signer or operational failure | Seed exposure limits, nonce/state rollback, power failure, concurrency, RBF, backups |
| T7 | Consensus divergence from parser/compiler/architecture differences | Canonical encodings, differential tests, deterministic verification, fuzzing |
| T8 | Future weakness in a shared hash, transcript or KDF | Dependency graph; migration prior to failure; no unsupported independence claims |
| T9 | Quantum mining advantage or network partition | Separate research; signature upgrade does not prevent reorgs or mining concentration |

## Security definition

Require existential unforgeability under chosen-message attack (EUF-CMA), with a clearly specified quantum adversary model. Distinguish classical signing queries from quantum oracle access; justify the relevant model. If transaction or witness malleability matters, additionally analyze strong unforgeability or canonicalization. State hash assumptions (preimage, second preimage, collision, PRF, domain separation and any random-oracle instantiation) separately. Define concrete bounds as functions of users, keys, signatures, messages, time and quantum queries. Track proof loss and the distinction between a proof bound and a known attack. Target security level is OPEN pending budget analysis; 128-bit single-target preimage estimates are not a system security claim.

## Classical sub-exponential ECDLP (`L[1/2]`) risk

This subsection tracks December 2026 classical cryptanalysis preprints under adversary class **T1** without asserting that secp256k1 is broken or selecting any final cryptographic primitive.

- **Verified facts (pinned text only; no independent human verification):**
  - Three December 2026 preprints propose classical sub-exponential algorithms for the elliptic curve discrete logarithm problem (ECDLP): Akshima et al., IACR ePrint `2026/3187` (`S202`, over `b`-bit prime fields, claiming `2^{O(b / (\log b)^{1/4})}` expected time via Boolean tensor networks; landing page pinned, origin PDF blocked by HTTP 403 `U47-1`); Kaiyi Zhang (`S200`, `kzoacn/math` release `ec-dlog-sqrt12-v1`, over arbitrary finite fields, claiming worst-case single-tape `L_q[1/2, c]` in Theorem 1.1 with an end-to-end Lean 4 proof cited at `ec-dlog-lean-v1`, and `L_q[1/2, \sqrt{12}]` in Theorem 1.2 without end-to-end Lean verification in that release); and Eike Kiltz (`S201`, Hexagon `2612.03048v1`, over general finite fields, claiming `L_q[1/2, 2]` bit time).
  - The preprints carry explicit provenance and practicality caveats from their own authors and venues: `S200`'s README states that the preprint is primarily AI-generated and that *"as of this version, no part has been both checked and understood by a human"*; `S201`'s Hexagon page marks *"Primarily AI-generated text"* and *"Human understanding: no parts"*; `S201` explicitly states that large hidden constants currently make the attack impractical for NIST P-256 and secp256k1, where Pollard's rho remains the most efficient known classical algorithm; and `S202` states that its estimated crossover with Pollard's rho lies far beyond NIST P-256, NIST P-521, and Ed25519.
- **Hypotheses and implications (conditional — if the asymptotic `L[1/2]` result survives independent human review):**
  - The claimed `L[1/2]` asymptotic complexity applies to arbitrary elliptic curves over finite fields, including secp256k1 and larger curves such as NIST P-521. If the asymptotic bound holds and subsequent work reduces its hidden constants, larger elliptic curves such as P-521 would not be a durable classical fallback.
  - Under **T1**, the motivation for hash-based transaction authorization (whose security reduces to hash-function assumptions such as SHA-256, subject to **T3** and **T8**) would no longer depend solely on fault-tolerant quantum computers (**T2**). This does not select a final primitive, and it does not establish that an active classical attack on secp256k1 exists today.
- **Open questions:**
  - Whether the mathematical arguments in `S200`, `S201`, and `S202` withstand independent human expert review.
  - Whether the Lean 4 formalizations (`ec-dlog-lean-v1` and subsequent commits on `kzoacn/math`) use only standard axioms and faithfully formalize standard ECDLP and its single-tape time cost.
  - What concrete computational cost, memory requirements, and crossover points against Pollard's rho emerge at 256-bit (secp256k1 / NIST P-256) and 521-bit (NIST P-521) curve orders, and whether hidden constants can be reduced to practical regimes.

## Non-assumptions

No claim that AI alone breaks ECC; no assumption that secp256k1 has an active break or SHA-256 a backdoor. No fixed Q-day prediction. Grover's ideal query complexity is not an engineering estimate. A compromised legacy key cannot distinguish its original holder from an adversary with equivalent information. No unconditional security against arbitrary future mathematical breakthroughs or fully compromised devices.

## Evidence rule

All numbers need source revision, parameter set, attack model, units and uncertainty. Do not scan for vulnerable live wallets, derive third-party private keys, or test attacks against real funds. Use synthetic fixtures and isolated local networks.
