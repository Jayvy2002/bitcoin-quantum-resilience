# Bitcoin Quantum Resilience (BQR)

Independent, open research on a verifiable post-quantum transition for Bitcoin.

A community research project, open to anyone who wants to read, reproduce, challenge or contribute. MIT licensed.

**Status: research bootstrap (2026-12-05). Not a Bitcoin Improvement Proposal, not affiliated with Bitcoin Core, no production cryptography, no real funds.**

## Mission

Develop and independently evaluate compact, robust post-quantum transaction authorization that preserves Bitcoin's permissionless validation, existing monetary rules, and practical node operation. The project does not create a currency, token, alternative chain, or trusted authority.

Institutional endorsement is not a security argument. Nor is institutional origin proof of sabotage. Require public specifications, reproducible parameter choices, explicit assumptions, independent cryptanalysis, and reproducible implementations. No claim is made that NSA, NIST, AI, or quantum computers have broken secp256k1 or SHA-256.

## Principles

These follow [ADR 0002](docs/decisions/0002-verification-first.md) and the [charter](docs/CHARTER.md).

- **Verify, do not trust.** No authority (standards body, agency, vendor, company or well-known developer) is an argument. A standard is a source among others and must be checked. Official test vectors are cross-checked against independent implementations and, where possible, regenerated from the pinned specification. The origin of every constant and parameter is traced, and unjustified values are flagged.
- **Minimal, publicly verifiable assumptions.** Where it is the research direction under study, prefer constructions whose security reduces to a hash function, with no trusted setup, no required third party and no closed component in a security claim. This is not a final primitive choice.
- **Self-custody is a design criterion.** Every evaluation considers the holder's ability to keep and spend funds alone, censorship resistance, fungibility, the absence of control points or allowlists, and the cost of running a full node on ordinary hardware. What should happen to unmigrated coins without the holder's consent is an open question, documented with sourced arguments from each side.
- **Evidence first.** Every claim is a verified fact, a hypothesis or an open question. Sources are pinned with revision, hash and license; negative results are kept; nothing is invented. Unknown is not a success.
- **Neutral and factual.** The project states criteria and checks them. It does not campaign for or against people or organizations.

## Research direction

Start by reproducing existing hash-based work (SLH-DSA/SPHINCS+, SHRINCS and related candidates); compare against lattice-based and other baselines. Study P2MR/BIP 360 as an integration candidate, not a complete quantum solution. Keep migration policy separate from new output design. Do not select a final primitive or force legacy coin migration before evidence and public debate.

## Start here

New here? See [Getting started](docs/GETTING-STARTED.md).

- [Charter](docs/CHARTER.md) — invariants and scope
- [Threat model](docs/THREAT_MODEL.md) — assumptions and failure scenarios
- [Research plan](research/README.md) and [sources](research/SOURCES.md) — evidence and candidate selection
- [Architecture](protocol/README.md) — commitment, signatures, consensus and activation
- [Migration](migration/README.md) — legacy UTXOs and recovery limitations
- [Wallet safety](wallet/README.md) — seed recovery, RBF, state and hardware wallets
- [Formal verification](formal/README.md) and [security gates](security/README.md)
- [Roadmap and backlog](docs/ROADMAP.md)
- [Agent instructions](AGENTS.md), [contribution rules](CONTRIBUTING.md), [security policy](SECURITY.md)

## Local quick start

Python 3.11+ and Git. No external Python dependencies. No network, secrets, or chain data required.

```sh
python -m unittest discover -s tests -v
python scripts/check_repo.py
python benchmarks/weight_model.py --inputs 2 --outputs 2 --signature 2420 --pubkey 1312 --extra-witness 40
```

The weight model is explicitly illustrative and not a transaction serializer or measured benchmark. CI checks only documentation structure and the model, not cryptographic security.

## Repository map

```text
docs/          charter, roadmap, decision records
research/      sources, candidate evaluation, dependency inventory
cryptography/  implementation and reproduction policy
protocol/      experimental consensus design
migration/     legacy outputs, capacity and recovery
wallet/        operational and signer safety
formal/        proof obligations
benchmarks/    reproducible measurement plan and size model
experiments/   isolated Bitcoin Core/regtest integration plan
security/      adversarial verification and release gates
bip/           unnumbered proposal outline
whitepaper/    working paper outline
scripts/       repository checks and optional GitHub publishing helper
tests/         local bootstrap tests
```

## Current milestone

M0: scaffold and evidence register. Next: pin primary source revisions, reproduce known test vectors, define security budgets, and obtain independent review of the threat model. No candidate is approved for real funds.

## How to contribute

1. Pick or propose a task as an [issue](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues) with the research question, sources, assumptions and acceptance criteria (see the roadmap).
2. Work in a focused branch and open one focused pull request per task. Include exact source revisions, commands, raw results and negative findings, and run `python scripts/check_repo.py` and `python -m unittest discover -s tests -v`.
3. Behavior changes need a fail-first test: it must fail without the change, for the expected reason, and pass with it. Cryptographic code also needs official vectors with pinned sources, negative tests and differential tests against a pinned reference.
4. Disclose AI assistance in the pull request (`Author-model:` line with the model name, if any). Review comes from a different author or, for AI work, a different provider and model family. AI review never replaces independent human expert review, and independent human reviewers and cryptanalysts are especially welcome.

See [CONTRIBUTING](CONTRIBUTING.md), [AGENTS](AGENTS.md) and the [charter](docs/CHARTER.md) for the full rules, including the conditions for merging.

## Security

This is an experimental research repository: no real funds, no production use, regtest and synthetic data only. Please report vulnerabilities privately, following the [security policy](SECURITY.md).

License: MIT for original project material (see [LICENSE](LICENSE)); upstream dependencies retain their own licenses. Publication and adoption are independent of GitHub hosting or any particular maintainer.
