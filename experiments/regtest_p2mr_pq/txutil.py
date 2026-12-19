"""Minimal transaction and block serialization for the isolated regtest harness.

Pure Python, no network, no keys. Byte orders follow the wire format: a `txid` here is
the double SHA-256 in serialization order; `display()` reverses it for RPC calls.
"""

from dataclasses import dataclass, field
from hashlib import sha256

from p2mr_pq_exp import rules

compact_size = rules.compact_size


def sha256d(data):
    return sha256(sha256(data).digest()).digest()


def display(hash_bytes):
    """Serialization-order hash -> RPC display hex."""
    return hash_bytes[::-1].hex()


def from_display(hex_string):
    return bytes.fromhex(hex_string)[::-1]


@dataclass
class TxIn:
    txid: bytes           # serialization order
    vout: int
    sequence: int = 0xfffffffd
    script_sig: bytes = b""
    witness: list = field(default_factory=list)


@dataclass
class TxOut:
    amount: int
    script_pubkey: bytes


@dataclass
class Tx:
    version: int
    inputs: list
    outputs: list
    locktime: int = 0

    def serialize(self, with_witness=True):
        witness = with_witness and any(i.witness for i in self.inputs)
        parts = [rules.u32(self.version)]
        if witness:
            parts.append(b"\x00\x01")
        parts.append(compact_size(len(self.inputs)))
        for i in self.inputs:
            parts += [i.txid, rules.u32(i.vout), compact_size(len(i.script_sig)), i.script_sig,
                      rules.u32(i.sequence)]
        parts.append(compact_size(len(self.outputs)))
        for o in self.outputs:
            parts += [o.amount.to_bytes(8, "little", signed=True), compact_size(len(o.script_pubkey)),
                      o.script_pubkey]
        if witness:
            parts += [rules.serialize_witness(i.witness) for i in self.inputs]
        parts.append(rules.u32(self.locktime))
        return b"".join(parts)

    def txid(self):
        return sha256d(self.serialize(with_witness=False))

    def wtxid(self):
        return sha256d(self.serialize())

    def weight(self):
        return 3 * len(self.serialize(with_witness=False)) + len(self.serialize())

    def vsize(self):
        return (self.weight() + 3) // 4


def spend_digest(tx, index, spent, leaf):
    """Experimental sighash (rules.digest) for input `index`; `spent` lists (amount, spk)."""
    inputs = tuple(rules.TxIn(i.txid, i.vout, i.sequence, amount, spk)
                   for i, (amount, spk) in zip(tx.inputs, spent))
    outputs = tuple(rules.TxOut(o.amount, o.script_pubkey) for o in tx.outputs)
    return rules.digest(rules.Tx(tx.version, tx.locktime, inputs, outputs), index, leaf)


# --- scripts -------------------------------------------------------------------------------

OP_TRUE_SCRIPT = b"\x51"
P2WSH_OP_TRUE = b"\x00\x20" + sha256(OP_TRUE_SCRIPT).digest()  # spent with witness [51]


def p2mr_output(version, script, path=()):
    """(scriptPubKey, leaf hash, control block) for one committed leaf and its Merkle path."""
    leaf = rules.leaf_hash(version, script)
    root = rules.merkle_root(leaf, path)
    return rules.script_pubkey(root), leaf, bytes([version | 1]) + b"".join(path)


def script_num(value):
    """Minimal CScriptNum encoding of a non-negative integer."""
    out = bytearray()
    while value:
        out.append(value & 0xff)
        value >>= 8
    if out and out[-1] & 0x80:
        out.append(0)
    return bytes(out)


def push_height(height):
    """CScript() << height, as checked by BIP 34."""
    if height == 0:
        return b"\x00"
    if 1 <= height <= 16:
        return bytes([0x50 + height])
    data = script_num(height)
    return bytes([len(data)]) + data


# --- blocks -------------------------------------------------------------------------------

def merkle_root(hashes):
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def target(bits):
    exponent, mantissa = bits >> 24, bits & 0x007fffff
    return mantissa << (8 * (exponent - 3))


@dataclass
class Block:
    version: int
    prev: bytes            # serialization order
    time: int
    bits: int
    txs: list
    nonce: int = 0

    def header(self):
        root = merkle_root([tx.txid() for tx in self.txs])
        return b"".join((rules.u32(self.version), self.prev, root, rules.u32(self.time),
                         rules.u32(self.bits), rules.u32(self.nonce)))

    def hash(self):
        return sha256d(self.header())

    def solve(self, limit=1 << 20):
        goal = target(self.bits)
        for nonce in range(limit):
            self.nonce = nonce
            if int.from_bytes(self.hash(), "little") <= goal:
                return self
        raise RuntimeError("no nonce found")

    def serialize(self):
        return self.header() + compact_size(len(self.txs)) + b"".join(tx.serialize() for tx in self.txs)

    def weight(self):
        base = len(self.header()) + len(compact_size(len(self.txs))) + sum(
            len(tx.serialize(with_witness=False)) for tx in self.txs)
        return 3 * base + len(self.serialize())


def coinbase(height, txs, value=0):
    """Coinbase with the BIP 34 height and the BIP 141 witness commitment.

    It pays `value` (default 0: paying less than subsidy plus fees is valid) to an
    OP_TRUE P2WSH output; the commitment output carries no value.
    """
    reserved = bytes(32)
    witness_root = merkle_root([bytes(32)] + [tx.wtxid() for tx in txs])
    commitment = b"\x6a\x24\xaa\x21\xa9\xed" + sha256d(witness_root + reserved)
    return Tx(2, [TxIn(bytes(32), 0xffffffff, 0xffffffff, push_height(height) + b"\x00", [reserved])],
              [TxOut(value, P2WSH_OP_TRUE), TxOut(0, commitment)], 0)


def build_block(tip_hash_hex, tip_height, tip_time, bits, txs):
    """A solved block on top of the given tip (RPC display hash) containing `txs`."""
    block = Block(0x20000000, from_display(tip_hash_hex), tip_time + 1, bits,
                  [coinbase(tip_height + 1, txs)] + list(txs))
    return block.solve()
