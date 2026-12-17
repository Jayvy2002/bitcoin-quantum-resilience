# Experimental protocol architecture — v0.1

No consensus rule, opcode number, witness version, leaf version or activation mechanism is assigned. This is a design agenda, not a normative specification.

1. Commitment layer: evaluate BIP360 P2MR and alternatives. A hidden elliptic key alone only reduces long exposure; protection during spend requires a suitable post-quantum authorization path. Analyze every spend path including unknown leaf semantics, key path, timelocks and recovery.
2. Signature layer: compare stateless hash-based baselines with compact candidates. Optional AND composition is a research alternative; no ECC-only bypass or weak recovery branch is allowed for a claimed PQ-only output.
3. Transcript: bind all intended transaction fields, input position, amount and previous output scripts using an explicitly defined sighash construction. Analyze domain separation, replay, malleability, SIGHASH modes and algorithm identifiers. Do not reuse BIP340 transcript blindly.
4. Consensus: define exact encoding, maximum lengths, stack rules (including 520-byte element issue), operation costs, failure and resource accounting. No floating-point or implementation-dependent verification. Fail closed for malformed signatures under activated rules; preserve upgrade semantics and explain unknown version behavior.
5. Wallet and policy: descriptors, PSBT, standardness, dust, fees, signing and recovery are distinct from consensus. Model new scripts with no unintended anyone-can-spend path under activated rules.
6. Deployment: regtest only. Compare soft-fork feasibility with old/new validation semantics explicitly. No claim of soft-fork compatibility before demonstrating accepted-set inclusion and activation assumptions. Existing rules and 4M weight cap remain baseline; CPU pricing may require dedicated research.

## Acceptance evidence

Canonical byte-level specification; valid/invalid vectors, edge cases, cross-platform differential verification; bounded CPU/memory for worst valid and invalid blocks; reorg and activation tests; independent review. No mainnet parameters or activation proposals until gates pass.

## Experimental specifications

[P2MR post-quantum spends, regtest v0](P2MR-PQ-REGTEST-v0.md) (issue #37) is an experiment for the isolated regtest prototype only. It assigns nothing and proposes no consensus change; the statements above still hold.
