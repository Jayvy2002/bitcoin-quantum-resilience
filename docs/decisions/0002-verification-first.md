# ADR 0002 — Verification-first, no trusted authorities, self-custody as a design criterion

Status: proposed, 2026-12-06. Recorded at the request of Jayvy (maintainer). This record is not accepted until the maintainer says so. It does not choose a primitive, a security level, or a migration policy, and it does not change consensus or mainnet rules.

## Context

ADR 0001 already set an independent, research-first scope without reliance on institutional endorsement. The charter already requires that self-custody be preserved, forbids a trusted setup or a centrally controlled allowlist, and states that institutional origin is neither a proof nor a disproof of a backdoor. This record turns those points into operational criteria. It does not weaken existing evidence rules: no fabricated claims, proofs, benchmarks or citations; every statement is a verified fact, a hypothesis, or an open question.

## Decision

1. **No authority is an argument.** Approval or publication by NIST, NSA, BSI, ANSSI, a vendor, a large company, or a well-known developer is never proof of security, correctness, or fitness for Bitcoin. A standard is a source among others and must be checked. "NIST approved it," or any equivalent appeal to authority, is never sufficient evidence. Institutional sources remain usable, under the same verification standard as any other source.

2. **Independent verification.** Official test vectors used as evidence are cross-checked against at least two independent implementations and against vectors regenerated locally from the pinned specification. The origin of each constant and parameter is traced (who chose it, on what public and reproducible justification). Unjustified values are flagged, including "nothing-up-my-sleeve" claims that lack a checkable construction. Backdoor and regulatory-capture risk is considered. A documented, sourced precedent is the removal of Dual_EC_DRBG from NIST SP 800-90A Revision 1 (June 2015). Appendix E of that publication states: "The Dual_EC_DRBG has been removed, and section numbers adjusted accordingly" (printed p. 100 of the official PDF; DOI https://doi.org/10.6028/NIST.SP.800-90Ar1 ; SHA-256 `d58e3dac4aaa5971c9a6a20a9bd5c13e2f1930cd1a199c0c00f768e7327355e2`, 2 417 007 bytes, retrieved 2026-12-06 from https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-90ar1.pdf ). This project cites that withdrawal as a verified fact. It does not treat later claims about intent, or about other algorithms, as proven unless they are independently sourced and checked.

3. **Prefer minimal, publicly verifiable assumptions.** Where it is the research direction under study, prefer schemes whose security reduces to a hash function; no trusted setup; no required third party; no closed or proprietary component as a dependency of a security claim. This is not a final primitive choice.

4. **Self-custody as a design criterion.** Every evaluation includes the effect on a holder's ability to keep and spend funds alone, censorship resistance, fungibility, the absence of a control point or allowlist, the feasibility of running a full node on ordinary hardware (verification cost and size), and the refusal of any confiscation or freeze of unmigrated coins without the holder's consent. The last item is an open question: document each side's arguments with verifiable sources; do not invent a settlement.

5. **Neutrality.** The repository stays factual and non-partisan. These values appear as explicit criteria and as verification requirements, not as activism or as attacks on persons or organizations.

## Consequences

Existing rigor is unchanged: pinned sources, classified claims, fail-first tests, and the rule that several AI reviews do not replace expert human review. Research already in flight, including work that uses official NIST ACVP vectors, is to be re-evaluated against this record. That re-evaluation is not itself a rejection, and a documented gap is not a success.

## Alternatives considered

- Treating a standards-body approval as sufficient evidence. Rejected: it conflicts with independent verification and with the Dual_EC_DRBG precedent cited above.
- Banning institutional sources. Rejected: they remain useful primary records when independently checked. This ADR itself cites a NIST publication.
- Choosing a final primitive or a migration policy in this record. Rejected as premature (ADR 0001).

## Revisit

After independent expert review, after R08, or if a cited source is shown to be misquoted. The maintainer may accept, amend, or decline this proposal.
