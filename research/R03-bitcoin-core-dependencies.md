# R03 — Bitcoin Core cryptographic dependency map

Map version 1, Bitcoin Core v29.0, commit `f490f5562d4b20857ef8d042c050763795fd43da` ([S40 source record](SOURCES.md#pinned-evidence-records-s40s59-r03), [pinned source tree](https://github.com/bitcoin/bitcoin/tree/f490f5562d4b20857ef8d042c050763795fd43da)). This release is a fixed research baseline. File paths and line numbers below refer to that tree. The [claim register](CLAIMS.md#r03--bitcoin-core-cryptographic-dependencies) distinguishes code observations from conditional security reasoning and open questions.

The map starts at normal block and spend validation, follows wallet paths that produce those spends, and identifies shared dependencies. Evidence consists of static source inspection and repository checks. The work used public source files without wallet data, chain data or network experiments. Source inspection establishes which code paths call a primitive. Each failure consequence below is conditional on a capability that defeats the property in its stated context.

## Consensus, transaction commitments and work

- **Block and spend validation (C160).** `src/validation.cpp:4046 CheckBlock` checks the header and transaction Merkle root. `ContextualCheckBlock` at 4267 invokes the witness commitment check and enforces block weight. `Chainstate::ConnectBlock` at 2440 selects `GetBlockScriptFlags` (2395), checks transaction sigop cost and calls `CheckInputScripts` (2163, called at 2701) with spent outputs from the UTXO view. `CScriptCheck::operator()` (2116) calls `VerifyScript`. A coinbase has no spent-output script. `ConnectBlock` has conditional historical script-check skipping at 2491–2517. Identical decoding, flag selection and validation results are required across nodes. Divergence can split views of spendability and settlement even when primitives remain secure.
- **Transaction identity (C161).** `src/primitives/transaction.cpp:81 CTransaction::ComputeHash` uses SHA256d of serialization without witness. `ComputeWitnessHash` at 86 uses SHA256d with witness, returning the txid when there is no witness. `src/hash.h:115 HashWriter::GetHash` performs two SHA-256 operations. Outpoints bind an output index to a txid. A feasible second preimage against an existing txid, or a usable collision between attacker-chosen valid transactions, could make identity ambiguous across dependency chains. The UTXO overwrite check in `src/validation.cpp:2604 Chainstate::ConnectBlock` constrains consequences. Wallet tracking and verification both rely on identity binding.
- **Block transaction and witness commitments (C162).** `src/consensus/merkle.cpp:66 BlockMerkleRoot` uses ordered txids and `ComputeMerkleRoot` uses SHA256d for pairs (57). `src/validation.cpp:3965 CheckMerkleRoot` checks the header root and rejects the mutation flag for duplicated pairs. `BlockWitnessMerkleRoot` (76) uses a zero coinbase leaf and subsequent wtxids. `src/validation.cpp:3998 CheckWitnessMalleation` compares SHA256d(witness root concatenated with the 32-byte coinbase reserved value) against the selected coinbase output commitment. The coinbase txid then enters the header Merkle root. Binding requires second-preimage resistance for fixed roots and collision resistance against crafted alternatives, together with tree and transaction validation. Loss of binding could admit ambiguous transaction or witness data under the same commitment if the alternative also passes the relevant checks. Nodes hash the tree and validate witnesses, so the associated computation and data are both relevant to node cost.
- **Header identity, proof of work and chain selection (C163).** `src/primitives/block.cpp:11 CBlockHeader::GetHash` SHA256d-hashes the header fields, including previous-block hash, Merkle root, time, compact target and nonce (`src/primitives/block.h:37`). `src/validation.cpp:3956 CheckBlockHeader` invokes `src/pow.cpp:140 CheckProofOfWork`. `CheckProofOfWorkImpl` (161) interprets the digest numerically and compares it with a range-checked target. `ContextualCheckBlockHeader` (4206) separately checks the expected `nBits` via `GetNextWorkRequired` (4214). `src/chain.cpp:131 GetBlockProof` derives per-block work from the target, accumulated at `src/node/blockstorage.cpp:228` and used by `FindMostWorkChain` (`src/validation.cpp:3273`). Header identity needs binding and mining security depends on the cost of finding a header below a target, including the distribution of reachable hashes. A practical target-search shortcut could concentrate mining power and increase reorg and censorship risk while a node's per-header test remains cheap. A usable fixed-header second preimage would instead threaten history binding. Signature changes leave these dependencies in place.
- **Verification caches and resource limits (C164).** `src/script/sigcache.cpp:20 SignatureCache` seeds separate SHA-256 prefixes for ECDSA and Schnorr. `ComputeEntryECDSA` (39) and `ComputeEntrySchnorr` (45) hash sighash, public key and signature. `src/validation.cpp:2163 CheckInputScripts` indexes the script execution cache using a salted SHA-256 state, wtxid and flags. Cache entries need binding to the verified inputs in their local context. An attainable alias to an already successful entry could make a cached result unreliable. Cold validation still pays the applicable cryptographic cost. The pinned limits include block weight 4,000,000 and block sigop cost 80,000 (`src/consensus/consensus.h:15,17`). Tapscript separately starts a budget from serialized witness-stack size plus an offset and charges 50 for each nonempty-signature check (`src/script/interpreter.cpp:346,361,1937`, `src/script/script.h:61`). These are accounting units. CPU, memory, storage and network costs require measurement.

## Script commitments and spend authorization

- **Legacy P2PK, P2PKH, multisig and P2SH (C165).** `src/script/interpreter.cpp:1958 VerifyScript` evaluates the unlocking and locking scripts. P2PK and bare multisig carry public keys directly. P2PKH commits to HASH160 of the serialized public key and checks ECDSA. P2SH commits to HASH160 of the serialized redeem script, then executes the supplied script (2008–2026). A nested witness path also checks the witness program (2043). `src/hash.h:49 CHash160` computes RIPEMD-160(SHA-256(data)). An alternative authorized key or redeem script matching a fixed commitment would require an applicable constrained preimage or second-preimage capability. A generic collision between freely selected messages does not by itself meet that condition. Key-hash outputs can defer first public-key exposure until spending, subject to disclosure elsewhere. P2SH authorization depends on the redeem script, with multisig adding checks and corresponding node work.
- **Native and nested SegWit v0 (C166).** `src/script/interpreter.cpp:1873 VerifyWitnessProgram` rebuilds the P2PKH-style HASH160 and signature check for P2WPKH (1893–1899). P2WSH compares a single SHA-256 of the witness script with the program before execution (1880–1892). Its binding assumptions depend on whether the commitment is fixed or can be adversarially prepared. A successful alternative authorized script defeats the outer commitment for that spend. Witness script execution and any signatures remain node work. The P2SH wrapper adds its own commitment edge to nested spends.
- **Taproot key path and script path (C167).** A native v1 Taproot output contains an x-only output key. `VerifyWitnessProgram` checks key-path Schnorr against that key (1918). For script path, `ComputeTapleafHash` (1828) hashes leaf version, CompactSize script length and script with `TapLeaf`. `ComputeTapbranchHash` (1833) hashes the two lexicographically ordered child hashes with `TapBranch`. `ComputeTaprootMerkleRoot` (1844) folds the proof. `VerifyTaprootCommitment` (1859) checks the output key and parity against the supplied internal key and root via `src/pubkey.cpp:240 ComputeTapTweakHash` and `CheckTapTweak` (251), using tagged SHA-256 `TapTweak` and a secp256k1 point tweak. `src/hash.cpp:85 TaggedHash` prefixes the data with two copies of SHA-256(tag). Binding requires an appropriately binding hash-and-tweak construction and correct encodings. A usable alternate opening could substitute a script path. A key-path forgery defeats spend authorization even for wallets that intended to spend only via a leaf. Nodes in the script case additionally hash the branch and verify the tweak, then execute the leaf under the relevant rules.
- **Script hash locks (C168).** `src/script/interpreter.cpp:1021–1040 EvalScript` maps `OP_RIPEMD160`, `OP_SHA1`, `OP_SHA256`, `OP_HASH160` and `OP_HASH256` to RIPEMD-160, SHA-1, SHA-256, HASH160 and SHA256d. For a fixed hash lock, finding a permitted preimage can satisfy that predicate without the intended secret. Collision resistance matters when a participant can prepare interchangeable openings. Any remaining signature, threshold or timelock conditions still apply. SHA-1 is a script option in this map, and its collision properties do not establish the cost of opening an arbitrary fixed digest. Nodes pay for the hash opcodes actually executed.
- **ECDSA and Schnorr verification (C169).** `src/script/interpreter.cpp:320 EvalChecksigPreTapscript` and the `OP_CHECKMULTISIG` path (1104–1166) use ECDSA. `EvalChecksigTapscript` (346) uses Schnorr for the defined 32-byte key type, and `OP_CHECKSIGADD` (1083) uses that tapscript path. `src/pubkey.cpp:277 CPubKey::Verify` calls vendored `secp256k1_ecdsa_verify`. `XOnlyPubKey::VerifySchnorr` (230) calls `secp256k1_schnorrsig_verify` (definition in `src/secp256k1/src/modules/schnorrsig/main_impl.h:221`), which uses the tagged SHA-256 challenge `BIP0340/challenge` (103). The shared curve assumption is resistance to secp256k1 discrete logs. Authorization also requires unforgeability under chosen-message attack, correct transcript binding, and consensus-compatible parsing and verification. A discrete-log or signing-integrity break sufficient for key recovery or forgery could let an adversary spend where the compromised keys meet the policy threshold. Public keys in P2PK or Taproot are exposed in the output, while previously hidden keys can become exposed at spend or by reuse. Actual attack budgets remain open.

## Signature messages

- **Legacy ECDSA (C170).** `src/script/interpreter.cpp:1249 CTransactionSignatureSerializer` and `SignatureHash` (1568, legacy branch at 1618) serialize a modified transaction and hash with SHA256d. The signing script replaces the current input script, other input scripts are cleared, and the mode selects covered inputs, sequences and outputs. The legacy branch excludes `OP_CODESEPARATOR` from script serialization and the pre-tapscript path removes the signature from legacy scriptCode. The legacy out-of-range `SIGHASH_SINGLE` branch returns the constant `uint256::ONE` (1622). The spent amount is outside this digest.
- **SegWit v0 ECDSA (C171).** The witness-v0 branch of `SignatureHash` (1573–1615) SHA256d-hashes a message containing version, mode-dependent prevout, sequence and output commitments, current outpoint, scriptCode, amount, current sequence, locktime and type. The shared transaction data can be precomputed (`PrecomputedTransactionData::Init`, 1398). The witness-v0 path does not take the legacy out-of-range constant branch.
- **Taproot and tapscript Schnorr (C172).** `src/script/interpreter.cpp:1478 SignatureHashSchnorr` uses a single tagged SHA-256 under `TapSighash`. The epoch, hash type, version and locktime are serialized. Unless `ANYONECANPAY` is set, single-SHA-256 aggregates include prevouts, spent amounts, spent scripts and sequences; otherwise the current outpoint, spent output and sequence are supplied directly. The output mode and input selection determine the remaining coverage. A present annex is committed by hash. Tapscript adds the tapleaf hash, key version and code-separator position. A missing corresponding output for `SIGHASH_SINGLE` fails. `SIGHASH_DEFAULT` selects ALL-style output coverage and is encoded distinctly in the transcript.
- **Required transcript properties (C173).** When a signature should authorize a particular covered transaction, an alternative permitted message with the same digest could reuse it even if the signature primitive remains unforgeable on distinct digests. This calls for collision resistance against chosen pairs, second-preimage resistance against fixed messages, and separation across distinct tagged roles. Mode-dependent omissions are intentional. Wallets need accurate prevout data and must understand what the chosen mode covers. Verification costs include serialization and hashing of the required fields, shared precomputed aggregates, and curve operations per evaluated signature. A replacement signature can retain the same hash and transcript dependencies.

## Wallet dependencies

- **Entropy, master keys and HD derivation (C174–C175).** `src/wallet/wallet.cpp:3785 SetupOwnDescriptorScriptPubKeyMans` generates a random key as seed material for `CExtKey::SetSeed` (`src/key.cpp:368`). `MakeNewKey` (161) samples `GetStrongRandBytes`; `src/random.cpp:559 SeedSlow` and `MixExtract` (487) show OS entropy and a SHA-512-based state mixer. This route uses raw seed material. External mnemonic import or recovery schemes are outside the trace. `SetSeed` applies HMAC-SHA512 with label `Bitcoin seed` as key and splits the output into master secret and chain code. `CKey::Derive` (292) and `CPubKey::Derive` (`src/pubkey.cpp:335`) use `src/hash.cpp:71 BIP32Hash` with parent chain code and a big-endian child index. Unhardened input starts with the compressed parent public key, and hardened input starts with zero followed by the parent secret. The left half supplies the scalar tweak, and the right half supplies the child chain code. Unhardened public derivation deliberately permits a holder of the extended public key to compute the public descendants and tweak. Consequently, disclosure of an unhardened child secret together with its parent extended public key exposes the parent secret by the scalar relation. HMAC assumptions include pseudorandomness for secret chain-code use and suitable binding and unpredictability of master derivation from a high-entropy seed under a public label. Predictable entropy, leaked master material or broken derivation can compromise multiple keys and wallet privacy. Restoring funds also requires the correct descriptors, derivation paths and any required signer material. These operations are wallet-side and impose no consensus verification work.
- **Descriptors, legacy wallets and signing (C176–C177).** `src/script/descriptor.cpp:350 BIP32PubkeyProvider` derives descriptor keys. `DescriptorScriptPubKeyMan::GetNewDestination` uses cached expansion (`src/wallet/scriptpubkeyman.cpp:2077,2101`), and signing obtains private expansions when needed (2498,2520,2536). The legacy manager has HD generation or random-key generation (1089–1106,1133,1216) and a separate signing entry point (623). `src/script/sign.cpp:37,62 MutableTransactionSignatureCreator` uses the same sighash routines as verification. `src/key.cpp:208 CKey::Sign` uses the vendored RFC6979 nonce function (`src/secp256k1/src/secp256k1.c:471`, HMAC-SHA256 construction). `CKey::SignSchnorr` (272) delegates to `secp256k1_schnorrsig_sign32` (431), with tagged SHA-256 nonce and auxiliary-input domains (`src/secp256k1/src/modules/schnorrsig/main_impl.h:15,31`). The standard transaction creator passes zero auxiliary data (`src/script/sign.cpp:88`). Signers require secret, correctly derived nonces, correct message binding and protection against side-channel leakage. Nonce failure can lead to key loss even if full-node verification behaves as designed. Incorrect derivation or lost descriptor state can prevent wallet recovery. PSBT is a handoff interface for external signing, with a distinct path at `src/wallet/external_signer_scriptpubkeyman.cpp:82`. Operations that depend on an external signer inherit its availability and trust assumptions. Nodes independently validate the resulting spend.
- **Wallet encryption and encoding (C178–C179).** `src/wallet/wallet.cpp:810 CWallet::EncryptWallet` generates a random wallet master key and salt, and uses the passphrase-derived key to encrypt the master key. `src/wallet/crypter.cpp:15 CCrypter::BytesToKeySHA512AES` derives key and IV by iterated salted SHA-512. `CCrypter::Encrypt` and `Decrypt` use AES-256-CBC (85,102). `EncryptSecret` (111) uses the wallet master key and an IV taken from the public-key hash supplied by the caller, e.g. at `src/wallet/scriptpubkeyman.cpp:2170`. `DecryptKey` checks recovered key material against the public key (`src/wallet/crypter.cpp:131–144`). Confidentiality depends on passphrase guessing cost, entropy, secret handling and AES security in this construction. Integrity and recoverability depend on the wallet format and checks. Lost credentials, weak passphrases or broken encryption can expose stored keys or prevent restoration. Base58Check uses a SHA256d-derived checksum (`src/base58.cpp:137 EncodeBase58Check`), and Bech32/Bech32m use polynomial checksums (`src/bech32.cpp:130,327 PolyMod, VerifyChecksum`). These encodings detect errors at wallet interfaces; consensus spends use scripts and witnesses. A checksum failure can impair destination handling, while AES and passphrase processing add wallet-only cost.

## ADR 0002 evaluation and open questions

- **Self-custody and control points.** A holder's independent ability to spend depends on retaining all required signing and recovery material. A local signer is available for supported policies when the holder controls the necessary material. Full-node checks evaluate public inputs under shared rules and impose no per-user allowlist in the traced authorization paths. Future recovery designs need evidence that one holder can recover without a privileged coordinator, whitelist or required third-party service. External signer operation and availability should be evaluated separately.
- **Censorship resistance and fungibility.** A work advantage can affect inclusion and reorgs independently of script choice. A migration or rescue rule that distinguishes output types, disclosure history or eligible recovery evidence could affect wallet acceptance, spend eligibility and fungibility. Those effects depend on the actual policy and how miners, wallets and recipients respond.
- **Ordinary-hardware full-node operation.** Measure cold and warm validation CPU, worst-case script/witness work, memory, block and witness storage, bandwidth and initial validation time separately. Track serialized sizes and limits with synthetic inputs. The code-level limits and precomputation above are baseline inputs to that work. No throughput, security budget or implementation independence is inferred.
- **Unmigrated coins without holder consent (C180).** Restriction proponents argue that allowing quantum theft may reward early attackers and harm other participants, and that deadlines or a rescue protocol could reduce exposed value. The pinned BIP 361 draft discusses these arguments and identifies unknown rescue coverage (S02, lines 107–140). The opposing concern is that destroying or restricting access can deprive a legitimate holder who could not migrate, including a holder constrained by an existing timelock beyond the deadline (S41, lines 43–88). The restriction and rescue proposals here are source-reported arguments. Coverage, holder consent, treatment of legacy scripts and backups, and effects on neutral verification remain unresolved.

## Reproduction and raw evidence

Run the acquisition commands from the research repository with PowerShell. `.r03-work` holds disposable source downloads. The numbered searches below run from the extracted Bitcoin Core root. They show matched tokens with file and line numbers, including multiple hits on a line when the token occurs more than once. Read the enclosing functions when rechecking a semantic claim.

```powershell
gh api repos/bitcoin/bitcoin/git/ref/tags/v29.0 --jq '.object'
gh api repos/bitcoin/bitcoin/git/tags/be613e616f499adaf841042de54bdc8e5e885328 --jq '.object'
New-Item -ItemType Directory .r03-work | Out-Null
$c = 'f490f5562d4b20857ef8d042c050763795fd43da'
curl.exe -fsSL --max-time 60 -o .r03-work/core.tar.gz "https://codeload.github.com/bitcoin/bitcoin/tar.gz/$c"
Get-FileHash -Algorithm SHA256 .r03-work/core.tar.gz | Select-Object -ExpandProperty Hash
(Get-Item .r03-work/core.tar.gz).Length
tar -xzf .r03-work/core.tar.gz -C .r03-work
gh api repos/bitcoin/bitcoin/contents/src/script/interpreter.cpp?ref=f490f5562d4b20857ef8d042c050763795fd43da --jq '.sha'
git hash-object --no-filters .r03-work/bitcoin-f490f5562d4b20857ef8d042c050763795fd43da/src/script/interpreter.cpp
$o = '4ab88bb0f76bfbdfec2db37efbd6ca79aca4a752'
curl.exe -fsSL --max-time 30 -o .r03-work/migration-discussion.md "https://raw.githubusercontent.com/bitcoinops/bitcoinops.github.io/$o/_posts/en/newsletters/2025-04-04-newsletter.md"
(Get-FileHash .r03-work/migration-discussion.md).Hash
(Get-Item .r03-work/migration-discussion.md).Length
Push-Location ".r03-work/bitcoin-$c"
rg -n 'Permission is hereby granted|THE SOFTWARE IS PROVIDED' COPYING src/secp256k1/COPYING
```

Output for tag resolution, archive hash and size, the two blob IDs, discussion hash and size, and license search:

```text
{"sha":"be613e616f499adaf841042de54bdc8e5e885328","type":"tag","url":"https://api.github.com/repos/bitcoin/bitcoin/git/tags/be613e616f499adaf841042de54bdc8e5e885328"}
{"sha":"f490f5562d4b20857ef8d042c050763795fd43da","type":"commit","url":"https://api.github.com/repos/bitcoin/bitcoin/git/commits/f490f5562d4b20857ef8d042c050763795fd43da"}
0411727F61E013B11EFFE21275D9B36950B9F7E86AE301AB67C830A0BF7E9075
12941163
a35306b69355792b31acb254a41d42caa60735f2
a35306b69355792b31acb254a41d42caa60735f2
353CBB4636929BF6D5E8B6809FCCFDB8AC862B17ECA56C845D48C3632292F0EA
47630
src/secp256k1/COPYING:3:Permission is hereby granted, free of charge, to any person obtaining a copy
src/secp256k1/COPYING:13:THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
COPYING:6:Permission is hereby granted, free of charge, to any person obtaining a copy
COPYING:16:THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
```

### Consensus, commitments and work

```powershell
rg -n -o --with-filename 'CBlockHeader::GetHash|HashWriter\{\} << \*this|SERIALIZE_METHODS\(CBlockHeader|CTransaction::Compute(Hash|WitnessHash)|Wtxid::FromUint256\(hash|TX_NO_WITNESS|TX_WITH_WITNESS|SHA256D64|Block(Witness)?MerkleRoot\(|leaves\[0\].SetNull\(\)|GetWitnessHash\(\)' src/primitives/block.cpp src/primitives/block.h src/primitives/transaction.cpp src/consensus/merkle.cpp
rg -n -o --with-filename 'bool CheckInputScripts|bool CheckBlock\(|static bool (CheckBlockHeader|CheckMerkleRoot|CheckWitnessMalleation|ContextualCheckBlockHeader|ContextualCheckBlock)\(|Chainstate::(ConnectBlock|FindMostWorkChain)|CScriptCheck::operator|unsigned int GetBlockScriptFlags|GetNextWorkRequired\(pindexPrev|CheckInputScripts\(tx, tx_state|CHash256\(\).Write\(hash_witness\)|GetBlockWeight\(block\)|bad-txns-duplicate|bad-txns-BIP30|ScriptExecutionCacheHasher\(\)|VerifyScript\(scriptSig|GetTransactionSigOpCost\(tx, view|UpdateCoins\(tx' src/validation.cpp
rg -n -o --with-filename 'unsigned int GetNextWorkRequired|bool CheckProofOfWork(Impl)?|DeriveTarget|UintToArith256\(hash\) > bnTarget|arith_uint256 GetBlockProof\(|nChainWork = .*GetBlockProof|nChainWork < pb->nChainWork|GetWitnessCommitmentIndex|MAX_BLOCK_WEIGHT = [0-9]+|MAX_BLOCK_SIGOPS_COST = [0-9]+|WITNESS_SCALE_FACTOR = [0-9]+' src/pow.cpp src/chain.cpp src/node/blockstorage.cpp src/consensus/validation.h src/consensus/consensus.h
```

```text
src/primitives/transaction.cpp:71:TX_NO_WITNESS
src/primitives/transaction.cpp:81:CTransaction::ComputeHash
src/primitives/transaction.cpp:83:TX_NO_WITNESS
src/primitives/transaction.cpp:86:CTransaction::ComputeWitnessHash
src/primitives/transaction.cpp:89:Wtxid::FromUint256(hash
src/primitives/transaction.cpp:92:TX_WITH_WITNESS
src/primitives/transaction.cpp:112:TX_WITH_WITNESS
src/consensus/merkle.cpp:57:SHA256D64
src/consensus/merkle.cpp:66:BlockMerkleRoot(
src/consensus/merkle.cpp:76:BlockWitnessMerkleRoot(
src/consensus/merkle.cpp:80:leaves[0].SetNull()
src/consensus/merkle.cpp:82:GetWitnessHash()
src/primitives/block.cpp:11:CBlockHeader::GetHash
src/primitives/block.cpp:13:HashWriter{} << *this
src/primitives/block.h:37:SERIALIZE_METHODS(CBlockHeader
src/validation.cpp:139:bool CheckInputScripts
src/validation.cpp:264:unsigned int GetBlockScriptFlags
src/validation.cpp:2116:CScriptCheck::operator
src/validation.cpp:2120:VerifyScript(scriptSig
src/validation.cpp:2163:bool CheckInputScripts
src/validation.cpp:2181:ScriptExecutionCacheHasher()
src/validation.cpp:2395:unsigned int GetBlockScriptFlags
src/validation.cpp:2440:Chainstate::ConnectBlock
src/validation.cpp:2608:bad-txns-BIP30
src/validation.cpp:2690:GetTransactionSigOpCost(tx, view
src/validation.cpp:2701:CheckInputScripts(tx, tx_state
src/validation.cpp:2714:UpdateCoins(tx
src/validation.cpp:3273:Chainstate::FindMostWorkChain
src/validation.cpp:3956:static bool CheckBlockHeader(
src/validation.cpp:3965:static bool CheckMerkleRoot(
src/validation.cpp:3984:bad-txns-duplicate
src/validation.cpp:3998:static bool CheckWitnessMalleation(
src/validation.cpp:4020:CHash256().Write(hash_witness)
src/validation.cpp:4046:bool CheckBlock(
src/validation.cpp:4206:static bool ContextualCheckBlockHeader(
src/validation.cpp:4214:GetNextWorkRequired(pindexPrev
src/validation.cpp:4267:static bool ContextualCheckBlock(
src/validation.cpp:4317:GetBlockWeight(block)
src/chain.cpp:131:arith_uint256 GetBlockProof(
src/consensus/validation.h:148:GetWitnessCommitmentIndex
src/consensus/consensus.h:15:MAX_BLOCK_WEIGHT = 4000000
src/consensus/consensus.h:17:MAX_BLOCK_SIGOPS_COST = 80000
src/consensus/consensus.h:21:WITNESS_SCALE_FACTOR = 4
src/pow.cpp:14:unsigned int GetNextWorkRequired
src/pow.cpp:140:bool CheckProofOfWork
src/pow.cpp:146:DeriveTarget
src/pow.cpp:161:bool CheckProofOfWorkImpl
src/pow.cpp:163:DeriveTarget
src/pow.cpp:167:UintToArith256(hash) > bnTarget
src/node/blockstorage.cpp:160:nChainWork < pb->nChainWork
src/node/blockstorage.cpp:228:nChainWork = (pindexNew->pprev ? pindexNew->pprev->nChainWork : 0) + GetBlockProof
src/node/blockstorage.cpp:442:nChainWork = (pindex->pprev ? pindex->pprev->nChainWork : 0) + GetBlockProof
```

### Script, transcripts and validation cost

```powershell
rg -n -o --with-filename 'static bool (EvalChecksigPreTapscript|EvalChecksigTapscript|VerifyTaprootCommitment|VerifyWitnessProgram)|bool (EvalScript|VerifyScript|SignatureHashSchnorr)|uint256 (SignatureHash|ComputeTapleafHash|ComputeTapbranchHash|ComputeTaprootMerkleRoot)|void PrecomputedTransactionData::Init|class CTransactionSignatureSerializer|case OP_(RIPEMD160|SHA1|SHA256|HASH160|HASH256|CHECKSIG|CHECKSIGADD|CHECKMULTISIG):|TaggedHash\("Tap[A-Za-z]+"\)|VALIDATION_WEIGHT_PER_SIGOP_PASSED|GetSerializeSize\(witness.stack\)|return uint256::ONE|ss << amount|ss << execdata.m_codeseparator_pos|WITNESS_V0_(SCRIPT|KEY)HASH_SIZE|VerifyWitnessProgram\(\*witness|IsPayToScriptHash\(\)|ss.GetSHA256\(\)|CheckSchnorrSignature\(stack.front' src/script/interpreter.cpp
rg -n -o --with-filename '^(class (CHash160|CHash256)|HashWriter TaggedHash)|CRIPEMD160\(\).Write|GetSHA256\(\)|GetHash\(\)|ComputeTapTweakHash|TaggedHash\("TapTweak"\)|secp256k1_(ecdsa_verify|schnorrsig_verify|xonly_pubkey_tweak_add_check)|BIP0340/(aux|nonce|challenge)' src/hash.h src/hash.cpp src/pubkey.cpp src/secp256k1/src/modules/schnorrsig/main_impl.h
rg -n -o --with-filename 'SignatureCache::(SignatureCache|ComputeEntryECDSA|ComputeEntrySchnorr)|GetTransactionSigOpCost|GetBlockWeight|VALIDATION_WEIGHT_PER_SIGOP_PASSED\{50\}' src/script/sigcache.cpp src/consensus/tx_verify.cpp src/consensus/validation.h src/script/script.h
```

```text
src/script/interpreter.cpp:320:static bool EvalChecksigPreTapscript
src/script/interpreter.cpp:346:static bool EvalChecksigTapscript
src/script/interpreter.cpp:361:VALIDATION_WEIGHT_PER_SIGOP_PASSED
src/script/interpreter.cpp:406:bool EvalScript
src/script/interpreter.cpp:1021:case OP_RIPEMD160:
src/script/interpreter.cpp:1022:case OP_SHA1:
src/script/interpreter.cpp:1023:case OP_SHA256:
src/script/interpreter.cpp:1024:case OP_HASH160:
src/script/interpreter.cpp:1025:case OP_HASH256:
src/script/interpreter.cpp:1058:case OP_CHECKSIG:
src/script/interpreter.cpp:1083:case OP_CHECKSIGADD:
src/script/interpreter.cpp:1104:case OP_CHECKMULTISIG:
src/script/interpreter.cpp:1236:bool EvalScript
src/script/interpreter.cpp:1249:class CTransactionSignatureSerializer
src/script/interpreter.cpp:1349:ss.GetSHA256()
src/script/interpreter.cpp:1360:ss.GetSHA256()
src/script/interpreter.cpp:1371:ss.GetSHA256()
src/script/interpreter.cpp:1381:ss.GetSHA256()
src/script/interpreter.cpp:1391:ss.GetSHA256()
src/script/interpreter.cpp:1398:void PrecomputedTransactionData::Init
src/script/interpreter.cpp:1456:void PrecomputedTransactionData::Init
src/script/interpreter.cpp:1457:void PrecomputedTransactionData::Init
src/script/interpreter.cpp:1461:TaggedHash("TapSighash")
src/script/interpreter.cpp:1462:TaggedHash("TapLeaf")
src/script/interpreter.cpp:1463:TaggedHash("TapBranch")
src/script/interpreter.cpp:1478:bool SignatureHashSchnorr
src/script/interpreter.cpp:1560:ss << execdata.m_codeseparator_pos
src/script/interpreter.cpp:1563:ss.GetSHA256()
src/script/interpreter.cpp:1568:uint256 SignatureHash
src/script/interpreter.cpp:1606:ss << amount
src/script/interpreter.cpp:1622:return uint256::ONE
src/script/interpreter.cpp:1828:uint256 ComputeTapleafHash
src/script/interpreter.cpp:1833:uint256 ComputeTapbranchHash
src/script/interpreter.cpp:1844:uint256 ComputeTaprootMerkleRoot
src/script/interpreter.cpp:1859:static bool VerifyTaprootCommitment
src/script/interpreter.cpp:1873:static bool VerifyWitnessProgram
src/script/interpreter.cpp:1880:WITNESS_V0_SCRIPTHASH_SIZE
src/script/interpreter.cpp:1893:WITNESS_V0_KEYHASH_SIZE
src/script/interpreter.cpp:1918:CheckSchnorrSignature(stack.front
src/script/interpreter.cpp:1937:GetSerializeSize(witness.stack)
src/script/interpreter.cpp:1958:bool VerifyScript
src/script/interpreter.cpp:1998:VerifyWitnessProgram(*witness
src/script/interpreter.cpp:2008:IsPayToScriptHash()
src/script/interpreter.cpp:2043:VerifyWitnessProgram(*witness
src/script/interpreter.cpp:2082:WITNESS_V0_KEYHASH_SIZE
src/script/interpreter.cpp:2085:WITNESS_V0_SCRIPTHASH_SIZE
src/script/interpreter.cpp:2110:IsPayToScriptHash()
src/hash.h:24:class CHash256
src/hash.h:49:class CHash160
src/hash.h:59:CRIPEMD160().Write
src/hash.h:115:GetHash()
src/hash.h:126:GetSHA256()
src/hash.h:136:GetHash()
src/hash.h:217:GetSHA256()
src/hash.h:219:HashWriter TaggedHash
src/hash.h:225:CRIPEMD160().Write
src/secp256k1/src/modules/schnorrsig/main_impl.h:15:BIP0340/nonce
src/secp256k1/src/modules/schnorrsig/main_impl.h:15:BIP0340/nonce
src/secp256k1/src/modules/schnorrsig/main_impl.h:31:BIP0340/aux
src/secp256k1/src/modules/schnorrsig/main_impl.h:31:BIP0340/aux
src/secp256k1/src/modules/schnorrsig/main_impl.h:69:BIP0340/aux
src/secp256k1/src/modules/schnorrsig/main_impl.h:103:BIP0340/challenge
src/secp256k1/src/modules/schnorrsig/main_impl.h:103:BIP0340/challenge
src/secp256k1/src/modules/schnorrsig/main_impl.h:221:secp256k1_schnorrsig_verify
src/hash.cpp:85:HashWriter TaggedHash
src/pubkey.cpp:235:secp256k1_schnorrsig_verify
src/pubkey.cpp:238:TaggedHash("TapTweak")
src/pubkey.cpp:240:ComputeTapTweakHash
src/pubkey.cpp:245:GetSHA256()
src/pubkey.cpp:247:GetSHA256()
src/pubkey.cpp:255:ComputeTapTweakHash
src/pubkey.cpp:256:secp256k1_xonly_pubkey_tweak_add_check
src/pubkey.cpp:264:ComputeTapTweakHash
src/pubkey.cpp:291:secp256k1_ecdsa_verify
src/script/script.h:61:VALIDATION_WEIGHT_PER_SIGOP_PASSED{50}
src/consensus/validation.h:137:GetBlockWeight
src/consensus/tx_verify.cpp:143:GetTransactionSigOpCost
src/script/sigcache.cpp:20:SignatureCache::SignatureCache
src/script/sigcache.cpp:39:SignatureCache::ComputeEntryECDSA
src/script/sigcache.cpp:45:SignatureCache::ComputeEntrySchnorr
```

### Wallet paths

```powershell
rg -n -o --with-filename 'BIP32Hash|CHMAC_SHA512|CExtKey::SetSeed|CKey::Derive|CPubKey::Derive|GetStrongRandBytes|GenerateRandomKey|CKey::MakeNewKey|CKey::Sign\(|CKey::SignSchnorr|secp256k1_(nonce_function_rfc6979|schnorrsig_sign32|ec_[a-z]+_tweak_add)|void GetOSRand|bool MixExtract|void SeedSlow|static int nonce_function_rfc6979' src/hash.cpp src/key.cpp src/pubkey.cpp src/random.cpp src/secp256k1/src/secp256k1.c
rg -n -o --with-filename 'CWallet::(SetupOwnDescriptorScriptPubKeyMans|SignTransaction|EncryptWallet)|master_key.SetSeed|GenerateNewSeed\(|GenerateNewKey\(|DeriveNewChildKey\(|DescriptorScriptPubKeyMan::(GetNewDestination|GetSigningProvider|SignTransaction|FillPSBT)|LegacyScriptPubKeyMan::(SignTransaction|FillPSBT)|ExternalSignerScriptPubKeyMan::FillPSBT|class BIP32PubkeyProvider|ExpandPrivate\(|CCrypter::(BytesToKeySHA512AES|SetKeyFromPassphrase)|AES256CBC(Encrypt|Decrypt)|EncryptSecret\(|DecryptSecret\(|CKey::VerifyPubKey|MutableTransactionSignatureCreator::Create(Sig|SchnorrSig)|bool ProduceSignature' src/wallet/wallet.cpp src/wallet/scriptpubkeyman.cpp src/wallet/crypter.cpp src/wallet/external_signer_scriptpubkeyman.cpp src/script/descriptor.cpp src/script/sign.cpp src/key.cpp
rg -n -o --with-filename 'std::string EncodeBase58Check|Encoding VerifyChecksum|uint32_t PolyMod|CScript GetScriptForDestination|bool CScript::IsPayToScriptHash' src/base58.cpp src/bech32.cpp src/addresstype.cpp src/script/script.cpp
```

```text
src/key.cpp:161:CKey::MakeNewKey
src/key.cpp:164:GetStrongRandBytes
src/key.cpp:208:CKey::Sign(
src/key.cpp:217:secp256k1_nonce_function_rfc6979
src/key.cpp:222:secp256k1_nonce_function_rfc6979
src/key.cpp:255:secp256k1_nonce_function_rfc6979
src/key.cpp:272:CKey::SignSchnorr
src/key.cpp:292:CKey::Derive
src/key.cpp:299:BIP32Hash
src/key.cpp:302:BIP32Hash
src/key.cpp:306:secp256k1_ec_seckey_tweak_add
src/key.cpp:352:GenerateRandomKey
src/key.cpp:368:CExtKey::SetSeed
src/key.cpp:372:CHMAC_SHA512
src/key.cpp:431:secp256k1_schnorrsig_sign32
src/key.cpp:443:GenerateRandomKey
src/secp256k1/src/secp256k1.c:471:static int nonce_function_rfc6979
src/secp256k1/src/secp256k1.c:507:secp256k1_nonce_function_rfc6979
src/secp256k1/src/secp256k1.c:657:secp256k1_ec_seckey_tweak_add
src/secp256k1/src/secp256k1.c:668:secp256k1_ec_seckey_tweak_add
src/secp256k1/src/secp256k1.c:676:secp256k1_ec_seckey_tweak_add
src/secp256k1/src/secp256k1.c:684:secp256k1_ec_privkey_tweak_add
src/secp256k1/src/secp256k1.c:685:secp256k1_ec_seckey_tweak_add
src/secp256k1/src/secp256k1.c:688:secp256k1_ec_pubkey_tweak_add
src/secp256k1/src/secp256k1.c:695:secp256k1_ec_pubkey_tweak_add
src/secp256k1/src/secp256k1.c:704:secp256k1_ec_pubkey_tweak_add
src/random.cpp:360:void GetOSRand
src/random.cpp:423:GetStrongRandBytes
src/random.cpp:487:bool MixExtract
src/random.cpp:559:void SeedSlow
src/random.cpp:633:GetStrongRandBytes
src/random.cpp:682:GetStrongRandBytes
src/pubkey.cpp:335:CPubKey::Derive
src/pubkey.cpp:340:BIP32Hash
src/pubkey.cpp:346:secp256k1_ec_pubkey_tweak_add
src/hash.cpp:71:BIP32Hash
src/hash.cpp:75:CHMAC_SHA512
src/key.cpp:236:CKey::VerifyPubKey
src/wallet/external_signer_scriptpubkeyman.cpp:82:ExternalSignerScriptPubKeyMan::FillPSBT
src/wallet/external_signer_scriptpubkeyman.cpp:85:DescriptorScriptPubKeyMan::FillPSBT
src/wallet/crypter.cpp:15:CCrypter::BytesToKeySHA512AES
src/wallet/crypter.cpp:41:CCrypter::SetKeyFromPassphrase
src/wallet/crypter.cpp:85:AES256CBCEncrypt
src/wallet/crypter.cpp:102:AES256CBCDecrypt
src/wallet/crypter.cpp:111:EncryptSecret(
src/wallet/crypter.cpp:121:DecryptSecret(
src/wallet/crypter.cpp:135:DecryptSecret(
src/script/sign.cpp:37:MutableTransactionSignatureCreator::CreateSig
src/script/sign.cpp:62:MutableTransactionSignatureCreator::CreateSchnorrSig
src/script/sign.cpp:502:bool ProduceSignature
src/script/descriptor.cpp:350:class BIP32PubkeyProvider
src/script/descriptor.cpp:743:ExpandPrivate(
src/script/descriptor.cpp:751:ExpandPrivate(
src/wallet/wallet.cpp:810:CWallet::EncryptWallet
src/wallet/wallet.cpp:2177:CWallet::SignTransaction
src/wallet/wallet.cpp:2196:CWallet::SignTransaction
src/wallet/wallet.cpp:3785:CWallet::SetupOwnDescriptorScriptPubKeyMans
src/wallet/wallet.cpp:3796:master_key.SetSeed
src/wallet/scriptpubkeyman.cpp:292:EncryptSecret(
src/wallet/scriptpubkeyman.cpp:446:GenerateNewSeed(
src/wallet/scriptpubkeyman.cpp:491:GenerateNewSeed(
src/wallet/scriptpubkeyman.cpp:623:LegacyScriptPubKeyMan::SignTransaction
src/wallet/scriptpubkeyman.cpp:641:LegacyScriptPubKeyMan::FillPSBT
src/wallet/scriptpubkeyman.cpp:844:EncryptSecret(
src/wallet/scriptpubkeyman.cpp:1089:GenerateNewKey(
src/wallet/scriptpubkeyman.cpp:1104:DeriveNewChildKey(
src/wallet/scriptpubkeyman.cpp:1133:DeriveNewChildKey(
src/wallet/scriptpubkeyman.cpp:1216:GenerateNewSeed(
src/wallet/scriptpubkeyman.cpp:1365:GenerateNewKey(
src/wallet/scriptpubkeyman.cpp:1444:GenerateNewKey(
src/wallet/scriptpubkeyman.cpp:1887:master_key.SetSeed
src/wallet/scriptpubkeyman.cpp:1921:master_key.SetSeed
src/wallet/scriptpubkeyman.cpp:2077:DescriptorScriptPubKeyMan::GetNewDestination
src/wallet/scriptpubkeyman.cpp:2170:EncryptSecret(
src/wallet/scriptpubkeyman.cpp:2378:EncryptSecret(
src/wallet/scriptpubkeyman.cpp:2465:DescriptorScriptPubKeyMan::GetSigningProvider
src/wallet/scriptpubkeyman.cpp:2479:DescriptorScriptPubKeyMan::GetSigningProvider
src/wallet/scriptpubkeyman.cpp:2498:DescriptorScriptPubKeyMan::GetSigningProvider
src/wallet/scriptpubkeyman.cpp:2520:ExpandPrivate(
src/wallet/scriptpubkeyman.cpp:2536:DescriptorScriptPubKeyMan::SignTransaction
src/wallet/scriptpubkeyman.cpp:2568:DescriptorScriptPubKeyMan::FillPSBT
src/addresstype.cpp:166:CScript GetScriptForDestination
src/script/script.cpp:224:bool CScript::IsPayToScriptHash
src/base58.cpp:137:std::string EncodeBase58Check
src/bech32.cpp:130:uint32_t PolyMod
src/bech32.cpp:327:Encoding VerifyChecksum
```

## Limits and review

Independent review is pending. No benchmark, vector reproduction, proof audit, release signature verification, Core build, runtime validation, wallet test or upstream acceptance is claimed. This scope excludes P2P transport, Lightning, Signet challenge internals, external mnemonic implementations, signer firmware and a full inventory of optional Script policies. The map records documented code paths at one revision, and open properties or failure scenarios carry no quantitative security claim. Review should re-walk the paths from the pinned artifact and check whether each conditional consequence follows under its stated capability.
