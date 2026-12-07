# Getting started — Bitcoin Quantum Resilience

An independent research project on post-quantum signatures for Bitcoin. The goal is not to create a currency or to modify the current network, but to produce reproducible results and a proposal that the community can verify. Security must be defensible from public assumptions and independent verification, without having to trust any institution. Hash-based signatures are the priority track, not a final choice.

## First mission

Read the [README](../README.md), [AGENTS](../AGENTS.md), [CHARTER](CHARTER.md), [THREAT_MODEL](THREAT_MODEL.md), [ROADMAP](ROADMAP.md) and [SOURCES](../research/SOURCES.md). Carry out tasks R01 then R02: pin the versions of the primary sources, verify the assumptions, and establish multi-user security budgets. In parallel, prepare the R03/R04 reproductions from explicitly pinned versions. Do not modify Bitcoin Core before R08/R09 are validated. Do not produce cryptography intended to protect real funds.

## Launch prompt for a research agent

> You are working on Bitcoin Quantum Resilience. Read the repository rules, then carry out R01 with evidence and versioned references. Distinguish verified facts, hypotheses and open questions. State precisely what existing work does and does not demonstrate. Prepare a plan proposal for R02 and independent validation criteria. Work in a focused pull request, run the local tests, and present results and limitations. Do not invent any benchmark or proof. Do not choose a final primitive and do not change consensus rules. Use only synthetic data and isolated local networks. No deployment, and no merge of cryptographic or consensus changes unless the conditions in the [charter](CHARTER.md) are met.

## Publishing to GitHub

This repository contains an initial Git history. If no remote exists, run from the repository root with an authenticated GitHub CLI: `bash scripts/publish-github.sh --private`. For a public repository, choose `--public` explicitly. The script refuses to modify an existing `origin` remote. The proposed visibility and MIT license should be confirmed by the maintainers before publication.
