# Project charter

## Goal and non-goals

Deliver reproducible research, candidate specifications, and a regtest-only integration that can be reviewed by the Bitcoin community. Preserve the existing supply schedule, chain history, permissionless participation and self-custody. Keep block weight and proof of work unchanged in the initial experiments. No altcoin, sale, token, investment solicitation, production wallet, mining attack or activation campaign.

## Trust minimization

- No trusted setup, secret parameter generation, privileged signing or upgrade key, or centrally controlled allowlist.
- Publish assumptions, derivations, rejected designs, negative results, and test vectors. Reproducible parameters constrain designer discretion but do not prove security.
- Evaluate public standards on technical merit, using independent papers and implementations. Institutional origin is neither a proof nor a disproof of a backdoor.
- Distinguish proven, conditional, experimentally observed, hypothesized and unknown claims. No unsupported security claims, no assertions about private institutional knowledge.
- Avoid inventing new primitives unless a documented gap survives reproduction and peer review.

## Governance

Maintainers coordinate research, not Bitcoin consensus. Changes require review proportionate to risk. Consensus and cryptographic changes require independent expert review; AI-generated work never counts as independent expert approval. Publish decision records with dissent and alternative designs. No project-controlled mechanism can switch algorithms on Bitcoin. Any deployment requires the normal public Bitcoin proposal and consensus process.

## Success definition

At minimum: pinned and reproducible baselines, concrete multi-user quantum security analysis, realistic wallet fault testing, bounded validation costs, consensus test vectors and independent reproduction. An unsuccessful candidate with well-documented limitations is a valid research result.
