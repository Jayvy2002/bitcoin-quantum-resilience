# Cryptographic reproduction lab

The [R04 SLH-DSA baseline](../research/R04-slh-dsa-baseline.md) provides adapters to two pinned upstream libraries. Add each upstream baseline under a separately documented adapter with pinned commit, license, build flags and reproducible test vectors; avoid vendoring unreviewed code. Prefer existing reviewed libraries for experimental baselines, then independent minimal verifier implementations. Never generate production keys or handle real seeds.

Proposed experimental interface: KeyGen(test entropy), Sign(secret, message, optional state), Verify(public key, message, canonical signature) -> bool. The adapter is not a consensus API. Specify exact message domain, randomness, parameter set, signature and key lengths, state limits, and rejection behavior. Key generation and signing must be reviewed for side channels; verification must be deterministic, bounded and reject malformed encodings. No custom primitives before documented research gap and expert approval.

Stage 1: known-answer tests for standardized stateless baseline. Stage 2: reproduce SHRINCS revision and parameter scripts. Stage 3: compare independent implementations and failure cases. Stage 4: investigate documented improvements only after review.
