# Bitcoin Quantum Resilience (BQR)

Independent, open research on a verifiable post-quantum transition for Bitcoin.

**Status: research bootstrap (2026-12-05). Not a Bitcoin Improvement Proposal, not affiliated with Bitcoin Core, no production cryptography, no real funds.**

## Mission

Develop and independently evaluate compact, robust post-quantum transaction authorization that preserves Bitcoin's permissionless validation, existing monetary rules, and practical node operation. The project does not create a currency, token, alternative chain, or trusted authority.

Institutional endorsement is not a security argument. Nor is institutional origin proof of sabotage. Require public specifications, reproducible parameter choices, explicit assumptions, independent cryptanalysis, and reproducible implementations. No claim is made that NSA, NIST, AI, or quantum computers have broken secp256k1 or SHA-256.

## Research direction

Start by reproducing existing hash-based work (SLH-DSA/SPHINCS+, SHRINCS and related candidates); compare against lattice-based and other baselines. Study P2MR/BIP 360 as an integration candidate, not a complete quantum solution. Keep migration policy separate from new output design. Do not select a final primitive or force legacy coin migration before evidence and public debate.

## Start here

French quick start: [Démarrage et prompt agent](docs/DEMARRAGE-FR.md).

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

License: MIT for original project material (see [LICENSE](LICENSE)); upstream dependencies retain their own licenses. Publication and adoption are independent of GitHub hosting or any particular maintainer.
