# Bitcoin Core integration lab

Not yet implemented. After baseline reproduction and review, pin a Bitcoin Core release/commit and create a separate local research branch. Use a clean build, regtest-only data directories and synthetic coins; disable public peer discovery/network access, use unique ports, never read user Bitcoin data directories or RPC credentials. Do not connect to mainnet/testnet/signet or broadcast real transactions.

Implement experimental verification and witness parsing behind explicit test-only configuration. Provide reproducible build and functional tests for success, failure, malformed witness, sighash mutations, script paths, resource caps, old/new rule behavior, activation boundaries, reorgs and wallet restore. Document diffs against upstream and avoid changing unrelated monetary or mining logic. Do not claim upstream acceptance.
