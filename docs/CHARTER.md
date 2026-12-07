# Project charter

## Goal and non-goals

Deliver reproducible research, candidate specifications, and a regtest-only integration that can be reviewed by the Bitcoin community. Preserve the existing supply schedule, chain history, permissionless participation and self-custody. Keep block weight and proof of work unchanged in the initial experiments. No altcoin, sale, token, investment solicitation, production wallet, mining attack or activation campaign.

## Trust minimization

- No trusted setup, secret parameter generation, privileged signing or upgrade key, or centrally controlled allowlist.
- Publish assumptions, derivations, rejected designs, negative results, and test vectors. Reproducible parameters constrain designer discretion but do not prove security.
- Evaluate public standards on technical merit, using independent papers and implementations. Institutional origin is neither a proof nor a disproof of a backdoor. No authority (standards body, vendor, or well-known implementer) is an argument; a standard is a source among others and must be checked. Official test vectors used as evidence are cross-checked against independent implementations and, where possible, regenerated from the pinned specification. See [ADR 0002](decisions/0002-verification-first.md) (accepted).
- Self-custody, censorship resistance, fungibility, the absence of a control point or allowlist, and the cost of running a full node on ordinary hardware are explicit evaluation criteria. The treatment of unmigrated coins without the holder's consent remains an open question, to be documented with sourced arguments, not settled in this charter.
- Distinguish proven, conditional, experimentally observed, hypothesized and unknown claims. No unsupported security claims, no assertions about private institutional knowledge.
- Avoid inventing new primitives unless a documented gap survives reproduction and peer review.

## Governance

Maintainers coordinate research, not Bitcoin consensus. Changes require review proportionate to risk. Consensus and cryptographic changes require independent expert review before any security claim or upstream step; AI-generated work never counts as independent expert approval. Merge delegation (2026-12-06): the maintainer, Jayvy, delegated full autonomy to the project pilot, including merging cryptographic changes in this regtest-only research repository. The pilot merges a pull request only after all of: green CI on the exact head SHA; an APPROVE from an independent review by a different provider and model family than the author and last fixer; fail-first proof for any code or test change; and conformance with ADR 0002. Unchanged guardrails: regtest and synthetic data only; no external publication or paid service without the maintainer's approval; stop and alert the maintainer on any critical finding. AI review never counts as independent human expert review: that remains a precondition for any security claim and for any step toward upstream Bitcoin proposals. Publish decision records with dissent and alternative designs. No project-controlled mechanism can switch algorithms on Bitcoin. Any deployment requires the normal public Bitcoin proposal and consensus process.

## Success definition

At minimum: pinned and reproducible baselines, concrete multi-user quantum security analysis, realistic wallet fault testing, bounded validation costs, consensus test vectors and independent reproduction. An unsuccessful candidate with well-documented limitations is a valid research result.
