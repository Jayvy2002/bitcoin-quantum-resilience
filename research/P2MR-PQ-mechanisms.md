# Comparison of mechanisms for post-quantum signatures in P2MR (issue #37)

**Scope:** choose what to prototype in regtest, not what Bitcoin should do. Candidates come from the [leaf-types report](WATCH-2026-12-07-leaf-types.md) §6 (PR #32). The analysis requested by issue #33 is not available yet and is not covered. **Result:** E1 and E2 are specified in [protocol/P2MR-PQ-REGTEST-v0.md](../protocol/P2MR-PQ-REGTEST-v0.md); E1 is implemented first. This is an experimental ordering, not a consensus proposal and not a primitive choice.

**Labels:** **[F]** fact read from a pinned source or computed by arithmetic (not executed in a node); **[H]** hypothesis or design judgment; **[Q]** open question. Nothing below was measured on a node, and no row is a safety claim.

## Why something is needed

Under BIP 360 0.13.0, a `0xc0` leaf runs under BIP 342, which rejects initial stack elements above 520 bytes; SLH-DSA signatures are 7,856 or 17,088 bytes (`C241`, `C267`, `C268`). **[F]** (text reading, not executed)

## Mechanisms

| ID | Mechanism |
|---|---|
| M1-script | New leaf version that runs Script with a raised element limit |
| **E1** | New leaf version with a fixed template, one large signature element (kept, first) |
| **E2** | New leaf version with a fixed template, signature in ≤ 520-byte elements (kept, second) |
| M2 | `OP_SUCCESSx`-derived opcode in leaf `0xc0` (`S101` lines 56–63) |
| M3-stack | Isolated signature stack read only by signature opcodes (`S122`) |
| M3-annex | Signature in the annex |
| M3-field | New transaction-level witness field or extension |

Chunking (the report's mechanism 4) is not a hook by itself: it needs a new opcode or leaf version. E2 is its narrowest form.

## Consensus hook, resources, malleability

| | Consensus hook needed | Resource and denial-of-service bounds | Witness malleability |
|---|---|---|---|
| M1-script | New leaf version and new Script rules **[F]** (`S65` line 239) | Needs rules for every opcode on large elements (blacklist or budget, `S122`) **[H]** | Script-dependent **[H]** |
| **E1** | New leaf version; no Script execution **[H]** | One verification per input; exact lengths; no opcode touches the signature **[H]** | One canonical item list; signer-side re-signing only **[H]** / strong unforgeability **[Q]** |
| **E2** | Same as E1 **[H]** | Same, plus concatenation; 520-byte limit unchanged; 16 or 33 of the 1,000 stack slots (`S101` line 131) **[F]** | Needs canonical chunk rules, which add rejection cases **[H]** |
| M2 | Redefine an `OP_SUCCESSx` opcode; limit check is skipped for the whole script **[F]** (`S101` lines 57–63) | Must then define limits for all other opcodes in that script **[H]** | Script-dependent; `MINIMALIF` still applies **[H]** |
| M3-stack | Interpreter restructure and new opcodes **[H]** | Signature cannot be duplicated or hashed by Script **[H]** (`S122`) | Needs a canonical stack encoding **[Q]** |
| M3-annex | New sighash rule: `TapSighash` commits to the annex, so a signature there is circular (`C270`) **[F]** | Annex has no per-element limit in the initial-stack check **[F]** (`S101` line 63); bounds must be added **[H]** | An excluded signature region is a new malleability surface **[H]** |
| M3-field | New serialization, witness commitment and relay rules **[H]** | Depends on the design **[Q]** | Depends on the design **[Q]** |

## Wallet and PSBT, full-node cost, self-custody

| | Wallet and PSBT impact | Full-node cost on ordinary hardware | Holder can spend alone |
|---|---|---|---|
| M1-script | New leaf, signature fields and script analysis **[H]** | Unbounded until the opcode rules exist **[Q]** | Yes, with software support; allows scripted policies **[H]** |
| **E1** | New leaf and signature field; finalized witness fits BIP 174 (`S180`) **[H]** | One verification and `N + 40` witness bytes at `m = 0`; worst block not measured **[F]** / **[Q]** | Yes; single key only, no multisig or timelock in the leaf **[H]** |
| **E2** | As E1, plus chunking in signer and finalizer **[H]** | As E1 plus 43 or 96 bytes per input **[F]** (`C268`) | As E1 **[H]** |
| M2 | Descriptors and script tools must treat `OP_SUCCESSx` scripts specially **[H]** | As M1-script **[Q]** | Yes; composition with ECC opcodes in one script interacts with any later ECC disabling (`C261`) **[H]** |
| M3-stack | New witness encoding in signers and PSBT **[H]** | Potentially the clearest bound; not measured **[Q]** | Yes, with software support **[H]** |
| M3-annex | Wallets are told not to use the annex today (`S100`) **[F]** | As E1 plus sighash changes **[Q]** | Risk of loss if a wallet uses it before rules exist **[H]** |
| M3-field | Largest change for wallets, PSBT and hardware signers **[H]** | **[Q]** | Depends on adoption of the new format **[Q]** |

## Censorship resistance, fungibility, control points

| | Censorship resistance | Fungibility | Control point or allowlist |
|---|---|---|---|
| Any new leaf version (M1, E1, E2) | The leaf version is visible at spend time and could be filtered by policy **[H]** | Uniform 32-byte output until spend; the spend reveals the scheme **[H]** | None in the rules; no trusted setup or certifier **[H]** |
| M2 | Same `0xc0` version as other scripts, but the opcode is visible at spend **[H]** | As above **[H]** | None **[H]** |
| M3-stack, M3-annex, M3-field | Non-upgraded relay may drop or not carry the data **[Q]** | A distinct witness format is visible **[H]** | A new witness discount would be a policy decision for someone to make **[Q]** |

Under all mechanisms, witness bytes of 7.9 to 17.2 kB raise the fee to spend compared with a 64-byte signature, which bears on who can afford to use self-custody (`C230`–`C232`). **[Q]**

## Unmigrated coins without holder consent: open

None of these mechanisms requires freezing, burning or expiring existing coins, and the specification adds no such rule. The policy question is not settled here:

- **For restrictions:** draft BIP 361 argues that quantum-exposed outputs could be taken by the earliest capable attacker (`S02`, `C82`).
- **Against restrictions without consent:** rescue coverage is uncertain and not known for P2PK (`S02`, `C84`); holders with long timelocks or offline holders would lose access, and non-consensual mechanisms are described as confiscation (`S41`, `S07`, `C180`, `C233`).
- **Disabling ECC in new outputs** is also disputed (`C265`).

## Why the others are not kept

- **M1-script:** the most flexible, but it requires a resource model for every opcode before it can be prototyped responsibly. Candidate for a later step if composition is needed. **[H]**
- **M2:** `OP_SUCCESSx` lifts the limit for a whole script, so it has the same resource-model problem as M1-script inside the version that also carries ECC opcodes. **[H]**
- **M3-stack, M3-field:** larger changes to the interpreter or serialization than a first experiment needs. **[H]**
- **M3-annex:** needs a new sighash definition (`C270`) and BIP 341 currently leaves the annex undefined. **[F]** / **[H]**

"Not kept" means not prototyped first. It is not a finding that a mechanism is unsafe.

## Limitations

Text reading and arithmetic only for this comparison. No node, relay or wallet experiment; no benchmark; no independent human expert review. The judgments marked **[H]** come from one AI research agent.
