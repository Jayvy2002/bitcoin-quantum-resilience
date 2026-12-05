# Formal assurance plan

Lean is a candidate, not a completed proof. Pin toolchain and libraries after review. Begin with syntax/serialization invariants, state-machine safety, transcript binding, resource bounds and precise cryptographic games. Record any axioms, random oracle modeling, reductions, concrete losses, unsupported conjectures and computational assumptions. Distinguish proofs in an abstract model from correctness of implementation and of the model itself.

Requirements: machine-checkable statements, reproducible build, no `sorry` or unreviewed axioms in a claimed proof, separate reviewer of model and proof, explicit correspondence between executable code and specification. Independent cryptanalysis and differential testing remain mandatory. Do not use an AI-generated proof or successful compilation as evidence of real-world security on its own.
