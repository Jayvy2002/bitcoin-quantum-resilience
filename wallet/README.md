# Wallet and signer safety

A UTXO can be spent once in a final chain but signed multiple times. Stateful constructions must remain safe across aborted signatures, RBF, conflicting PSBTs, reorgs, power loss, cloned devices, stale backups, and concurrent signing. Reserve state durably before exposing a signature; prove that every crash/recovery transition is safe. A local counter alone cannot coordinate independent restored devices.

Evaluate a stateless default, stateful optimization only when its assumptions are enforced, and fallback whose security is not degraded by prior misuse of the compact path. A fallback cannot repair a primary path already forgeable; both reachable paths need separate proofs. Test derivation, domain separation, independent seeds where required, entropy, backup and hardware display of transaction intent. Evaluate descriptor and PSBT interoperability and hardware resource limits. No real mnemonics in test vectors; use labeled synthetic entropy and prohibit production wallet imports.

Acceptance: exhaustive fault/state transition model, reproducible backup restore and concurrency tests, explicit lifetime signature budgets, no silent downgrade, independent hardware/software review. If safe recovery cannot be demonstrated, reject the stateful path for general wallets.
