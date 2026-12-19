"""End-to-end functional tests on isolated regtest nodes (no wallet, synthetic coins only).

Scenario A, patched bitcoind with `-regtest -p2mrpqregtest=1`, run under strace:
  funding by regtest mining, P2MR-PQ outputs for E1/E2 x SLH-DSA-SHA2-128s/128f, negative
  spends rejected by testmempoolaccept, sendrawtransaction and submitblock, valid spends
  through the mempool and through submitblock, a reorg (invalidateblock/reconsiderblock)
  over a block of P2MR-PQ spends, weight checks, a near-4,000,000 WU block of E1-128f
  spends and an over-weight one, network counters, and a file/network syscall audit.
Scenario B, the same patched binary without the switch, and scenario C, unpatched
  upstream v29.0: witness v2 spends are non-standard in the mempool and anyone-can-spend
  in blocks, with identical results on both binaries.

    PYTHONPATH=experiments:protocol:cryptography python3 -m regtest_p2mr_pq.functional \
        --bitcoind PATCHED/bin/bitcoind --upstream-bitcoind UPSTREAM/bin/bitcoind \
        --reference-lib build/r04/libslhdsa.so --out results.json

Keys come from SHA-256 of public labels: synthetic, never to be used for funds.
"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time

from p2mr_pq_exp import rules

from . import node as nodes
from . import txutil
from .txutil import Tx, TxIn, TxOut

LABEL = "bqr-r10-functional"
COIN = 100_000_000
SUBSIDY = 50 * COIN          # regtest coinbase value below height 150
FEE = 50_000
SPEC_WITNESS_BYTES = {("E1", 1): 7896, ("E1", 2): 17128, ("E2", 1): 7939, ("E2", 2): 17224}
VERSION = {"E1": rules.LEAF_SINGLE, "E2": rules.LEAF_CHUNKED}


def synth(label, size=16):
    return sha256(f"{LABEL}/{label}".encode()).digest()[:size]


class Key:
    def __init__(self, backend, suite, label):
        self.backend, self.suite = backend, suite
        self.parameter_set = rules.SUITES[suite][0]
        self.public, self.secret = backend.keygen(self.parameter_set, synth(f"{label}/sk_seed"),
                                                  synth(f"{label}/sk_prf"), synth(f"{label}/pk_seed"))
        self.script = bytes([suite]) + self.public

    def sign(self, message):
        return self.backend.sign(self.parameter_set, self.secret, message, b"", None)


class Leaf:
    """One committed leaf: encoding (E1/E2 or a raw version), key, optional Merkle path."""

    def __init__(self, key, encoding, path=(), version=None):
        self.key, self.encoding = key, encoding
        self.version = VERSION.get(encoding, version)
        self.script = key.script
        self.spk, self.leaf, self.control = txutil.p2mr_output(self.version, self.script, path)


class Check:
    """Collects named results; any failed expectation makes the run fail."""

    def __init__(self):
        self.results, self.failures = {}, []

    def record(self, name, value, ok=True, why=""):
        self.results[name] = value
        status = "ok" if ok else "FAIL"
        print(f"[{status}] {name}: {json.dumps(value, sort_keys=True)[:400]}", flush=True)
        if not ok:
            self.failures.append(f"{name}: {why or value}")


class Chain:
    """Synthetic funding on one node: coinbases mined to an OP_TRUE P2WSH output."""

    def __init__(self, node):
        self.node = node
        self.descriptor = f"raw({txutil.P2WSH_OP_TRUE.hex()})"
        node.call("generatetodescriptor", 120, self.descriptor)
        self.next_coinbase = 1

    def mine(self, count=1):
        return self.node.call("generatetodescriptor", count, self.descriptor)

    def fund(self, outputs):
        """One transaction from a mature coinbase to `outputs` (amount, spk); mined at once."""
        height = self.next_coinbase
        self.next_coinbase += 1
        block = self.node.call("getblock", self.node.call("getblockhash", height), 1)
        coinbase_txid = txutil.from_display(block["tx"][0])
        change = SUBSIDY - sum(a for a, _ in outputs) - FEE
        tx = Tx(2, [TxIn(coinbase_txid, 0, 0xfffffffd, b"", [txutil.OP_TRUE_SCRIPT])],
                [TxOut(a, s) for a, s in outputs] + [TxOut(change, txutil.P2WSH_OP_TRUE)])
        self.node.call("sendrawtransaction", tx.serialize().hex())
        self.mine()
        txid = tx.txid()
        return [(txid, vout, amount, spk) for vout, (amount, spk) in enumerate(outputs)]

    def tip(self):
        header = self.node.call("getblockheader", self.node.call("getbestblockhash"))
        return header["hash"], header["height"], max(header["time"], header["mediantime"]), int(header["bits"], 16)

    def block_with(self, txs):
        return txutil.build_block(*self.tip(), txs)


def spend(utxo, leaf, signer=None, sign=True, mutate_before=None, mutate_after=None, amount_out=None):
    """A one-input transaction spending a P2MR-PQ `utxo` (txid, vout, amount, spk) to OP_TRUE."""
    txid, vout, amount, spk = utxo
    tx = Tx(2, [TxIn(txid, vout, 0xfffffffd)],
            [TxOut(amount_out if amount_out is not None else amount - FEE, txutil.P2WSH_OP_TRUE)])
    if mutate_before:
        mutate_before(tx)
    message = txutil.spend_digest(tx, 0, [(amount, spk)], leaf.leaf)
    signature = (signer or leaf.key).sign(message) if sign else bytes(rules.SUITES[leaf.key.suite][1])
    tx.inputs[0].witness = rules.signature_elements(leaf.version, signature) + [leaf.script, leaf.control]
    if mutate_after:
        mutate_after(tx)
    return tx


def rejection(node, chain, tx_hex, block_hex=None):
    """(testmempoolaccept reason, sendrawtransaction error, submitblock result)."""
    try:
        result = node.call("testmempoolaccept", [tx_hex])[0]
        mempool = result.get("reject-reason", "allowed" if result.get("allowed") else "?")
    except nodes.RPCError as error:
        mempool = "rpc-error: " + error.message
    try:
        node.call("sendrawtransaction", tx_hex)
        relay = "accepted"
    except nodes.RPCError as error:
        relay = error.message
    tip_before = node.call("getbestblockhash")
    try:
        submit = node.call("submitblock", block_hex)
    except nodes.RPCError as error:
        submit = "rpc-error: " + error.message
    if node.call("getbestblockhash") != tip_before:
        submit = f"ACCEPTED ({submit})"
    return mempool, relay, submit


# --- scenario A ---------------------------------------------------------------------------

def scenario_p2mr(binary, backend, check, strace):
    node = nodes.Node(binary, "p2mr", p2mr=True, extra=("-debug=bench", "-txindex=1"), strace=strace)
    node.start()
    try:
        _scenario_p2mr(node, backend, check)
        isolation(node, check)
    finally:
        node.stop()
    if strace:
        writes, reads, connects, binds = nodes.file_and_network_audit(strace, node.tmp)
        home_bitcoin = [p for p in reads + writes if "/.bitcoin" in p]
        check.record("audit: paths written outside the temporary directory", writes, not writes)
        # Exempt, and listed for the record: the metadata-only stat() of "/", "/tmp", "/home"
        # and "/proc" by Bitcoin Core's RandAddStaticEnv() (node.ENTROPY_STAT_PATHS).
        check.record("audit: non-system paths read outside the temporary directory",
                     {"reads": reads, "exempt entropy stat() calls": nodes.entropy_stats(strace)},
                     set(reads) <= {str(Path(binary).resolve())}, "only the binary itself")
        check.record("audit: paths under any .bitcoin directory", home_bitcoin, not home_bitcoin)
        check.record("audit: successful inet connect() targets", connects, not connects)
        check.record("audit: successful inet bind() addresses", binds, set(binds) <= {"127.0.0.1"})
    node.cleanup()


def _scenario_p2mr(node, backend, check):
    chain = Chain(node)
    s, f, w = Key(backend, 1, "key-128s"), Key(backend, 2, "key-128f"), Key(backend, 1, "key-128s-wrong")
    e1s, e1f, e2s, e2f = Leaf(s, "E1"), Leaf(f, "E1"), Leaf(s, "E2"), Leaf(f, "E2")
    e1s_m1 = Leaf(s, "E1", path=(e2s.leaf,))
    e1w = Leaf(w, "E1")
    c0 = Leaf(s, "c0", version=0xc0)
    check.record("info", {"keys": {"128s": s.public.hex(), "128f": f.public.hex(), "wrong": w.public.hex()},
                          "scriptPubKeys": {n: l.spk.hex() for n, l in (("E1-128s", e1s), ("E1-128f", e1f),
                                                                        ("E2-128s", e2s), ("E2-128f", e2f),
                                                                        ("E1-128s-m1", e1s_m1))}})
    amount = 1_000_000
    names = ("e1s", "e1f", "e2s", "e2f", "e1s_m1", "e1w", "c0", "neg", "blk")
    leaves = (e1s, e1f, e2s, e2f, e1s_m1, e1w, c0, e1s, e2f)
    utxo = dict(zip(names, chain.fund([(amount, leaf.spk) for leaf in leaves])))
    twin = chain.fund([(2 * amount, e1s.spk)])[0]  # same scriptPubKey, other txid and amount

    created = node.call("gettxout", txutil.display(utxo["e1s"][0]), utxo["e1s"][1])
    check.record("P2MR-PQ output created", {"scriptPubKey": created["scriptPubKey"]["hex"],
                                            "type": created["scriptPubKey"]["type"]},
                 created["scriptPubKey"]["hex"] == e1s.spk.hex())

    # Negative spends: each rejected by the mempool, relay and block validation.
    def set_version(tx):
        tx.version = 3

    def set_amount(tx):
        tx.outputs[0].amount -= 1

    def to_twin(tx):
        tx.inputs[0].txid, tx.inputs[0].vout = twin[0], twin[1]

    def flip_sig(tx):
        tx.inputs[0].witness[0] = bytes([tx.inputs[0].witness[0][0] ^ 1]) + tx.inputs[0].witness[0][1:]

    def wrong_reveal(tx):
        tx.inputs[0].witness[-2] = e1w.script

    def control_extra(tx):
        tx.inputs[0].witness[-1] += b"\x00"

    def control_bit(tx):
        tx.inputs[0].witness[-1] = bytes([tx.inputs[0].witness[-1][0] & 0xfe]) + tx.inputs[0].witness[-1][1:]

    def path_flip(tx):
        control = bytearray(tx.inputs[0].witness[-1])
        control[5] ^= 1
        tx.inputs[0].witness[-1] = bytes(control)

    def single_item(tx):
        tx.inputs[0].witness = tx.inputs[0].witness[-1:]

    def split(tx):
        sig = tx.inputs[0].witness[0]
        tx.inputs[0].witness[0:1] = [sig[:520], sig[520:]]

    def truncate(tx):
        tx.inputs[0].witness[0] = tx.inputs[0].witness[0][:-1]

    def annex(tx):
        tx.inputs[0].witness.append(b"\x50\xaa")

    negatives = (
        ("corrupted signature", "R12", spend(utxo["neg"], e1s, mutate_after=flip_sig)),
        ("wrong public key revealed for the committed leaf", "R6", spend(utxo["neg"], e1s, mutate_after=wrong_reveal)),
        ("signature by another key than the committed one", "R12", spend(utxo["e1w"], e1w, signer=s)),
        ("sighash mutation: tx.version after signing", "R12", spend(utxo["neg"], e1s, mutate_after=set_version)),
        ("sighash mutation: output amount after signing", "R12", spend(utxo["neg"], e1s, mutate_after=set_amount)),
        ("sighash mutation: spent txid, vout and amount after signing", "R12",
         spend(utxo["neg"], e1s, mutate_after=to_twin)),
        ("control block one byte too long", "R4", spend(utxo["neg"], e1s, mutate_after=control_extra)),
        ("control byte low bit cleared", "R5", spend(utxo["neg"], e1s, mutate_after=control_bit)),
        ("Merkle path sibling altered (m = 1)", "R6", spend(utxo["e1s_m1"], e1s_m1, mutate_after=path_flip)),
        ("malformed witness: control block only", "R3", spend(utxo["neg"], e1s, mutate_after=single_item)),
        ("malformed witness: E1 signature split in two", "R10", spend(utxo["neg"], e1s, mutate_after=split)),
        ("malformed witness: signature one byte short", "R11", spend(utxo["neg"], e1s, mutate_after=truncate)),
        ("annex present", "R7", spend(utxo["neg"], e1s, mutate_after=annex)),
        ("committed leaf version 0xc0 (outside the experiment, fail closed)", "D", spend(utxo["c0"], c0)),
    )
    for name, rule, tx in negatives:
        mempool, relay, submit = rejection(node, chain, tx.serialize().hex(), chain.block_with([tx]).serialize().hex())
        tag = f"P2MR-PQ {rule}:"
        ok = all(tag in text for text in (mempool, relay, submit)) and "ACCEPTED" not in submit
        check.record(f"negative: {name}", {"rule": rule, "testmempoolaccept": mempool,
                                           "sendrawtransaction": relay, "submitblock": submit}, ok)

    # Non-canonical CompactSize in the witness: the node cannot even decode it (R1).
    good = spend(utxo["neg"], e1s)
    raw = good.serialize()
    control = good.inputs[0].witness[-1]
    position = raw.rindex(bytes([len(control)]) + control)
    bad = raw[:position] + b"\xfd" + len(control).to_bytes(2, "little") + raw[position + 1:]
    block = chain.block_with([good])
    block_raw = block.serialize()
    bad_block = block_raw.replace(raw, bad)
    mempool, relay, submit = rejection(node, chain, bad.hex(), bad_block.hex())
    check.record("negative: non-canonical CompactSize in the witness (R1)",
                 {"testmempoolaccept": mempool, "sendrawtransaction": relay, "submitblock": submit},
                 "decode" in mempool.lower() and "decode" in relay.lower() and "decode" in submit.lower())

    # Valid spends through the mempool, mined by the node's own block assembler.
    valid = {"E1-128s": (utxo["e1s"], e1s), "E1-128f": (utxo["e1f"], e1f), "E2-128s": (utxo["e2s"], e2s),
             "E2-128f": (utxo["e2f"], e2f), "E1-128s-m1": (utxo["e1s_m1"], e1s_m1)}
    spent = {}
    for name, (coin, leaf) in valid.items():
        tx = spend(coin, leaf)
        result = node.call("testmempoolaccept", [tx.serialize().hex()])[0]
        txid = node.call("sendrawtransaction", tx.serialize().hex())
        witness_bytes = len(rules.serialize_witness(tx.inputs[0].witness))
        expected = SPEC_WITNESS_BYTES[(leaf.encoding, leaf.key.suite)] + 32 * (len(leaf.control) // 32)
        spent[name] = tx
        check.record(f"valid mempool: {name}", {
            "allowed": result["allowed"], "vsize": result.get("vsize"), "txid": txid,
            "weight": tx.weight(), "witness_bytes": witness_bytes, "spec_witness_bytes": expected},
            result["allowed"] and txid == txutil.display(tx.txid()) and result["vsize"] == tx.vsize()
            and witness_bytes == expected)
    mempool = node.call("getrawmempool")
    block_hash = chain.mine()[0]
    block = node.call("getblock", block_hash, 2)
    in_block = {tx["txid"] for tx in block["tx"]}
    check.record("valid spends mined by generatetodescriptor", {
        "block": block_hash, "height": block["height"], "block_weight": block["weight"],
        "max_block_weight": 4_000_000, "spends_in_mempool_before": sorted(set(mempool) & {
            txutil.display(t.txid()) for t in spent.values()}).__len__(),
        "spends_in_block": len(in_block & {txutil.display(t.txid()) for t in spent.values()}),
        "tx_weights": {n: t["weight"] for n in spent for t in block["tx"] if t["txid"] == txutil.display(spent[n].txid())}},
        all(txutil.display(t.txid()) in in_block for t in spent.values()) and block["weight"] <= 4_000_000)
    for name, tx in spent.items():
        confirmed = node.call("getrawtransaction", txutil.display(tx.txid()), True)
        if confirmed["weight"] != tx.weight() or confirmed["blockhash"] != block_hash:
            check.record(f"confirmed {name}", confirmed["weight"], False, "weight or block differs")

    # Reorg over the block of P2MR-PQ spends.
    ids = {txutil.display(t.txid()) for t in spent.values()}
    node.call("invalidateblock", block_hash)
    back = set(node.call("getrawmempool"))
    tip_after = node.call("getbestblockhash")
    node.call("reconsiderblock", block_hash)
    check.record("reorg: invalidateblock then reconsiderblock", {
        "tip_after_invalidate_is_parent": tip_after == block["previousblockhash"],
        "spends_back_in_mempool": len(ids & back),
        "tip_after_reconsider": node.call("getbestblockhash") == block_hash,
        "spends_in_mempool_after_reconsider": len(ids & set(node.call("getrawmempool")))},
        tip_after == block["previousblockhash"] and ids <= back
        and node.call("getbestblockhash") == block_hash and not ids & set(node.call("getrawmempool")))

    # A valid spend through submitblock.
    tx = spend(utxo["blk"], e2f)
    block = chain.block_with([tx])
    result = node.call("submitblock", block.serialize().hex())
    check.record("valid E2-128f spend through submitblock", {
        "submitblock": result, "tip": node.call("getbestblockhash") == txutil.display(block.hash()),
        "block_weight": block.weight()}, result is None and node.call("getbestblockhash") == txutil.display(block.hash()))

    resource_limits(node, chain, backend, f, check)


def resource_limits(node, chain, backend, key, check):
    """Largest block of E1-128f spends under 4,000,000 WU, then one input more."""
    leaf = Leaf(key, "E1")
    count = 240
    coins = []
    while len(coins) < count:
        coins += chain.fund([(200_000, leaf.spk)] * 120)

    def big_tx(n, sign):
        tx = Tx(2, [TxIn(c[0], c[1], 0xfffffffd) for c in coins[:n]],
                [TxOut(sum(c[2] for c in coins[:n]) - 10 * FEE, txutil.P2WSH_OP_TRUE)])
        spent = [(c[2], c[3]) for c in coins[:n]]
        for index in range(n):
            signature = key.sign(txutil.spend_digest(tx, index, spent, leaf.leaf)) if sign else bytes(17088)
            tx.inputs[index].witness = [signature, leaf.script, leaf.control]
        return tx

    fits = max(n for n in range(1, count) if chain.block_with([big_tx(n, False)]).weight() <= 4_000_000)
    started = time.perf_counter()
    over = big_tx(fits + 1, True)
    signing = time.perf_counter() - started
    under = Tx(over.version, over.inputs[:fits], [TxOut(sum(c[2] for c in coins[:fits]) - 10 * FEE,
                                                        txutil.P2WSH_OP_TRUE)])
    spent = [(c[2], c[3]) for c in coins[:fits]]
    for index in range(fits):  # the output changed: sign again
        under.inputs[index].witness = [key.sign(txutil.spend_digest(under, index, spent, leaf.leaf)),
                                       leaf.script, leaf.control]
    policy = node.call("testmempoolaccept", [under.serialize().hex()])[0]
    over_block = chain.block_with([over])
    over_result = node.call("submitblock", over_block.serialize().hex())
    under_block = chain.block_with([under])
    log_offset = len(node.debug_log())
    started = time.perf_counter()
    under_result = node.call("submitblock", under_block.serialize().hex())
    elapsed = time.perf_counter() - started
    bench = [line.strip() for line in node.debug_log()[log_offset:].splitlines()
             if re.search(r"- (Verify \d+ txins|Connect block|Connect total)", line)]
    check.record("resource: tx weight above the standard limit", {
        "inputs": fits, "tx_weight": under.weight(), "max_standard_tx_weight": 400_000,
        "testmempoolaccept": policy.get("reject-reason")}, policy.get("reject-reason") == "tx-size")
    check.record("resource: block one E1-128f input over 4,000,000 WU", {
        "inputs": fits + 1, "block_weight": over_block.weight(), "submitblock": over_result},
        over_block.weight() > 4_000_000 and over_result == "bad-blk-weight")
    check.record("resource: largest block of E1-128f spends under 4,000,000 WU", {
        "inputs": fits, "block_weight": under_block.weight(), "submitblock": under_result,
        "submitblock_seconds": round(elapsed, 3), "python_signing_seconds_for_fits_plus_1": round(signing, 1),
        "script_check_threads": "bitcoind default -par", "nproc": os.cpu_count(), "bench_log": bench},
        under_result is None and node.call("getbestblockhash") == txutil.display(under_block.hash())
        and under_block.weight() <= 4_000_000)


def isolation(node, check):
    info = node.call("getnetworkinfo")
    totals = node.call("getnettotals")
    value = {"getconnectioncount": node.call("getconnectioncount"), "connections": info["connections"],
             "connections_in": info["connections_in"], "connections_out": info["connections_out"],
             "localaddresses": info["localaddresses"], "getpeerinfo": node.call("getpeerinfo"),
             "totalbytesrecv": totals["totalbytesrecv"], "totalbytessent": totals["totalbytessent"],
             "chain": node.call("getblockchaininfo")["chain"]}
    check.record("isolation: network counters", value,
                 value["getconnectioncount"] == 0 and value["connections"] == 0 and not value["getpeerinfo"]
                 and value["totalbytesrecv"] == 0 and value["totalbytessent"] == 0 and value["chain"] == "regtest"
                 and not value["localaddresses"])


# --- scenarios B and C --------------------------------------------------------------------

def scenario_upstream(binary, backend, label):
    """Witness v2 behaviour without the switch; returns comparable results."""
    node = nodes.Node(binary, label, p2mr=False).start()
    results = {}
    try:
        chain = Chain(node)
        key = Key(backend, 1, "key-128s")
        leaf = Leaf(key, "E1")
        coins = chain.fund([(1_000_000, leaf.spk)] * 3)
        created = node.call("gettxout", txutil.display(coins[0][0]), coins[0][1])["scriptPubKey"]
        results["created output type"] = created["type"]
        valid = spend(coins[0], leaf)
        garbage = Tx(2, [TxIn(coins[1][0], coins[1][1], 0xfffffffd, b"", [b"\x00", b"\x00"])],
                     [TxOut(coins[1][2] - FEE, txutil.P2WSH_OP_TRUE)])
        corrupted = spend(coins[2], leaf, mutate_after=lambda tx: tx.inputs[0].witness.__setitem__(
            0, bytes([tx.inputs[0].witness[0][0] ^ 1]) + tx.inputs[0].witness[0][1:]))
        for name, tx in (("valid SLH-DSA spend", valid), ("garbage witness [00, 00]", garbage),
                         ("corrupted signature", corrupted)):
            policy = node.call("testmempoolaccept", [tx.serialize().hex()])[0]
            block = chain.block_with([tx])
            submitted = node.call("submitblock", block.serialize().hex())
            accepted = node.call("getbestblockhash") == txutil.display(block.hash())
            results[name] = {"testmempoolaccept": policy.get("reject-reason", "allowed"),
                             "submitblock": submitted, "block accepted": accepted}
    finally:
        node.cleanup()
    return results


def unknown_option(binary):
    """Upstream v29.0 must not know -p2mrpqregtest (regtest only, nothing else started)."""
    node = nodes.Node(binary, "upstream-option", p2mr=True)
    try:
        node.start()
        return "started (unexpected)"
    except RuntimeError as error:
        return str(error).strip().splitlines()[-1]
    finally:
        node.cleanup()


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bitcoind", type=Path, required=True, help="patched bitcoind")
    parser.add_argument("--upstream-bitcoind", type=Path, help="unpatched v29.0 bitcoind")
    parser.add_argument("--reference-lib", type=Path, required=True, help="libslhdsa.so (S16)")
    parser.add_argument("--out", type=Path, help="write the results as JSON")
    parser.add_argument("--no-strace", action="store_true")
    args = parser.parse_args()
    from slh_dsa_baseline import adapter
    backend = adapter.Reference(args.reference_lib)
    check = Check()
    check.record("binaries", {name: {"sha256": sha256(path.read_bytes()).hexdigest()}
                              for name, path in (("patched bitcoind", args.bitcoind),
                                                 ("upstream bitcoind", args.upstream_bitcoind)) if path})
    strace = None
    if not args.no_strace and shutil.which("strace"):
        strace = Path(nodes.tempfile.mkdtemp(prefix="bqr-r10-strace-")) / "bitcoind.strace"
    scenario_p2mr(args.bitcoind, backend, check, strace)
    patched_off = scenario_upstream(args.bitcoind, backend, "switch-off")
    check.record("patched bitcoind without -p2mrpqregtest", patched_off,
                 all(v["testmempoolaccept"] == "bad-txns-nonstandard-inputs" and v["block accepted"]
                     for k, v in patched_off.items() if k != "created output type"))
    if args.upstream_bitcoind:
        upstream = scenario_upstream(args.upstream_bitcoind, backend, "upstream")
        check.record("unpatched upstream v29.0 bitcoind", upstream, upstream == patched_off,
                     "results differ from the patched binary without the switch")
        message = unknown_option(args.upstream_bitcoind)
        check.record("unpatched upstream v29.0 with -p2mrpqregtest=1", message, "p2mrpqregtest" in message)
    if strace:
        shutil.rmtree(strace.parent, ignore_errors=True)
    if args.out:
        args.out.write_text(json.dumps({"results": check.results, "failures": check.failures},
                                       indent=1, sort_keys=True) + "\n")
    print(f"P2MR-PQ functional: {len(check.results) - 2} checks, {len(check.failures)} failures")
    for failure in check.failures:
        print("FAILURE " + failure)
    return 1 if check.failures else 0


if __name__ == "__main__":
    sys.exit(main())
