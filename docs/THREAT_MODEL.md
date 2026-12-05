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

## Non-assumptions

No claim that AI alone breaks ECC; no assumption that secp256k1 has an active break or SHA-256 a backdoor. No fixed Q-day prediction. Grover's ideal query complexity is not an engineering estimate. A compromised legacy key cannot distinguish its original holder from an adversary with equivalent information. No unconditional security against arbitrary future mathematical breakthroughs or fully compromised devices.

## Evidence rule

All numbers need source revision, parameter set, attack model, units and uncertainty. Do not scan for vulnerable live wallets, derive third-party private keys, or test attacks against real funds. Use synthetic fixtures and isolated local networks.
