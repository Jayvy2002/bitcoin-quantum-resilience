# Legacy UTXO migration

Separate track from new output authorization. Map output types, public-key exposure on and off chain, address reuse and reveal-on-spend risks. P2PK and Taproot keys may be publicly visible; hashed outputs can still have exposure through reuse, xpub disclosure or a spend. No category is universally quantum safe. Do not publish target lists or use real wallets in adversarial testing.

| Option | Benefit | Unresolved tradeoff |
|---|---|---|
| Voluntary migration before compromise | Preserves choice and existing ownership semantics | Adoption, capacity, fees, inactive owners |
| Pre-commitment to PQ authorization before exposure/compromise | Can preserve cryptographic evidence | Requires consensus design, timely owner action and replay protection |
| Legacy signature restrictions | May prevent some quantum theft | May freeze legitimate funds; contentious policy |
| Proof of extra wallet secret | May help eligible HD wallets | Not universal; witness privacy, entropy, binding and proof assumptions |
| No restriction | Preserves legacy spend rules | Quantum theft if exposed keys become forgeable |

Fundamental limit: if owner and attacker have identical usable secret information, a verifier cannot establish original ownership cryptographically. Do not promise rescue for arbitrary P2PK outputs or assume lost coins should be confiscated, burned or redistributed. No migration deadline, seizure, freeze or fork policy is selected.

Simulation plan: synthetic cohorts by output type, balance, exposure and activity; estimate weight, fee competition, adoption and confirmation bottlenecks. Include batching, change, reorgs, wallet upgrades and adversarial congestion. Sensitivity analysis rather than point forecast. BIP361 is a reference proposal, not an adopted rule.

Candidate non-confiscation plans and a synthetic scenario specification for R11: [research/R39-non-confiscation-migration.md](../research/R39-non-confiscation-migration.md). None is selected.
