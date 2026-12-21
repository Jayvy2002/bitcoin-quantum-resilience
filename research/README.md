# Research workstream

First reproduce, then improve. Maintain [source register](SOURCES.md), [candidate matrix](CANDIDATES.md) and [dependency inventory](DEPENDENCIES.md). Record search dates, query strings, inclusion/exclusion criteria, source versions, proof model and reproducibility status. Track counterexamples and rejected candidates, not only favorable results.

For each construction: independently derive parameters; document degree of designer discretion; reproduce published known-answer vectors; compare at matched security budgets, signer usage and aggregate risk; perform worst-case verifier analysis; review side channels and fault safety. Benchmark original and independently written verification implementations before advocating consensus changes.

Research questions: can a compact hash-based scheme tolerate realistic multi-device and restore behavior? Can a stateless fallback protect funds without a weaker alternative path? Can a commitment or sighash change reduce shared dependence on SHA-256 without creating new malleability or consensus hazards? What is the smallest deployable change compatible with future upgrades?

Watch and design reports: [leaf types, 2026-12-07](WATCH-2026-12-07-leaf-types.md) and [Delving #3338 design analysis](DELVING-3338-design-analysis.md) (P-521 option, Tripwire). Neither selects a design. Migration report: [non-confiscation approaches, candidate plans and synthetic R11 scenarios](R39-non-confiscation-migration.md) (#39). It selects no policy.

Deliverables: versioned evidence records, baseline reproduction reports, risk matrix, reviewed candidate shortlist. Do not assign numerical scores until hard security requirements are met. Unknown is not pass.
