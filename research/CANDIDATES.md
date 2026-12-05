# Candidate evaluation — not an adoption decision

| Candidate | Purpose | Key concerns |
|---|---|---|
| BIP340 Schnorr | Classical size/performance baseline | Shor breaks discrete logarithm |
| Lamport / WOTS+ | Educational and proof baselines | One-time constraints, signatures and state |
| XMSS / LMS | Stateful reference families | Rollback, backup and multi-device reuse |
| SPHINCS+ / SLH-DSA | Stateless hash-based baseline | Large signatures, multi-target bounds, cost |
| SHRINCS / related hash-based proposals | Compact Bitcoin-specific research | Exact proof bounds, state safety, fallback, evolving draft |
| ML-DSA / Falcon or successors | Lattice comparison | Assumptions, encoding, signing side channels, public key size |
| MPC-in-the-head / FAEST | Alternative symmetric-primitive research | Proof sizes, transcript assumptions, verification cost |

Compare full spend witness (public key, signature, script, proof, encoding), output size, signing and verification costs, memory, hardware compatibility, state recovery, assumptions, concrete security, total signature limits and migration compatibility. Record evidence ID per result. No winner has been selected. Compare SHA-256-based and SHAKE-based published variants only where specified; a new hash substitution is a new construction requiring analysis.
