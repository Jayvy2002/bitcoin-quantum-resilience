# Source register

Initial register assembled 2026-12-05. Primary-source links are starting points; before a reproducibility run, record exact document revision or Git SHA, retrieval date, file hash and license. No source has been fully proof-audited by this project. Entries marked discovery must be checked before relying on them.

| ID | Source | Role |
|---|---|---|
| S01 | [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) | Candidate output commitment; does not alone secure keys revealed at spend |
| S02 | [BIP 361](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki) | Migration proposal; policy and recovery require separate analysis |
| S03 | [Kudinov & Nick, Hash-based Signature Schemes for Bitcoin, ePrint 2025/2203](https://eprint.iacr.org/2025/2203) | Primary hash-based research, preprint; reproduce parameter scripts |
| S04 | [SHRINCS first draft discussion](https://groups.google.com/g/bitcoindev/c/HbVboXIFiG8) | Candidate semi-stateful specification |
| S05 | [OP_CHECKSHRINCS](https://blog.blockstream.com/op_checkshrincs-a-hash-based-signature-opcode-for-post-quantum-bitcoin) | Integration proposal, not activated consensus |
| S06 | [Bitcoin Optech quantum resistance](https://bitcoinops.org/en/topics/quantum-resistance/) | Literature discovery and status tracking |
| S07 | [Optech 2026-12-04](https://bitcoinops.org/en/newsletters/2026/12/04/) | SHRINCS security and stack-limit discussions |
| S08 | [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA reference standard, not an institutional trust assumption |
| S09 | [SPHINCS+ project](https://sphincs.org/) | Academic construction and reference code; discovery |
| S10 | [Keccak team](https://keccak.team/) | Alternative hash construction; discovery |
| S11 | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA comparison; discovery |
| S12 | [Bitcoin Core](https://github.com/bitcoin/bitcoin) | Upstream consensus implementation; pin exact release/commit |
| S13 | [BIP 340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki), [341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki), [342](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki), [141](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki) | Baseline signatures, sighash, script and weight; discovery |
| S14 | [SafeCurves](https://safecurves.cr.yp.to/) | Parameter rigidity and historical curve comparisons; discovery |
| S15 | [Lean](https://lean-lang.org/) | Candidate proof assistant; discovery |

S01–S08 landing pages/discussions were checked during bootstrap. Remaining entries are starting references, not verified research findings. No current exposure percentage or signature-size claim for moving experimental proposals is frozen here.

## Evidence record template

Source ID; exact version/commit; date; archival URL; SHA-256 of artifact; license; claim; location (section/page); assumptions; reproduction steps; observed output; reviewer; confidence; open objections. Keep raw logs and negative results. Never infer authors' motives from curve choice alone.
