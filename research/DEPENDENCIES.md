# Cryptographic dependency inventory

Initial conceptual map; validate each entry against pinned consensus and wallet code. SHA-256 is used in transaction and block commitments, proof of work and tagged hashing; HASH160 combines SHA-256 and RIPEMD-160 in legacy contexts. Schnorr/ECDSA depend on secp256k1. Wallet derivation commonly uses HMAC-SHA512/BIP32 and separate mnemonic/KDF standards. New signatures may rely on SHA-256, SHAKE or other specified primitives, but their output commitments and sighashes can still rely on SHA-256. Entropy, compiler, firmware and signer implementation are shared dependencies.

For each edge record: input/output, purpose, security property required, encoding and domain tag, shared consumers, consequences of failure, migration mechanism and evidence. Do not claim two signatures are independent if they share a transcript, seed, hash, hardware or parser. AND composition can resist one unforgeability failure only under suitable binding and independence assumptions; OR composition is limited by its weakest reachable path. Recovery paths and timelocks must be analyzed explicitly.

No initial PoW or hash replacement; a severe SHA-256 failure would require separate system-wide redesign and consensus discussion. Keccak's independent origin is not sufficient reason to alter a proven construction.
