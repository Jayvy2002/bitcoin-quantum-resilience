# Bitcoin Core integration lab

Current prototype: [regtest_p2mr_pq/](regtest_p2mr_pq/README.md) (R10, issue #10), an experimental regtest-only patch of the pinned Bitcoin Core `v29.0` archive implementing [P2MR-PQ-REGTEST-v0](../protocol/P2MR-PQ-REGTEST-v0.md) behind `-regtest -p2mrpqregtest=1`, with a reproducible build, a 69-vector differential, functional regtest tests and an isolation audit. It makes no security claim and has had no independent human review.

Guidance for this lab: pin a Bitcoin Core release/commit and keep every change as a patch applied to a verified upstream archive. Use a clean build, regtest-only data directories and synthetic coins; disable public peer discovery/network access, use unique ports, never read user Bitcoin data directories or RPC credentials. Do not connect to mainnet/testnet/signet or broadcast real transactions.

Implement experimental verification and witness parsing behind explicit test-only configuration. Provide reproducible build and functional tests for success, failure, malformed witness, sighash mutations, script paths, resource caps, old/new rule behavior, activation boundaries, reorgs and wallet restore. Document diffs against upstream and avoid changing unrelated monetary or mining logic. Do not claim upstream acceptance.
