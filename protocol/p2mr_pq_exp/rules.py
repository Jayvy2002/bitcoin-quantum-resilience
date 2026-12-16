"""Experimental regtest-only P2MR spend rules with post-quantum signatures.

Specification: ../P2MR-PQ-REGTEST-v0.md. This is not a consensus rule or a proposal:
no leaf version, suite identifier or tag below is assigned by anyone.
"""

from dataclasses import dataclass
from hashlib import sha256

LEAF_SINGLE = 0xfa   # E1: one signature element
LEAF_CHUNKED = 0xfc  # E2: signature split into elements of at most 520 bytes
SUITES = {0x01: ("SLH-DSA-SHA2-128s", 7856), 0x02: ("SLH-DSA-SHA2-128f", 17088)}
SCRIPT_SIZE = 33     # suite identifier (1) || public key (32)
CHUNK_SIZE = 520
MAX_PATH = 128
ANNEX_TAG = 0x50
SIGHASH_TAG = b"BQR/regtest-experimental/P2MR-PQ/sighash/v0"
RULES = ("R1", "R2", "R3", "R4", "R5", "R6", "D", "R7", "R8", "R9", "R10", "R11", "R12")


@dataclass(frozen=True)
class TxIn:
    txid: bytes          # 32 bytes, serialization order
    vout: int
    sequence: int
    amount: int          # amount of the spent output
    script_pubkey: bytes  # scriptPubKey of the spent output


@dataclass(frozen=True)
class TxOut:
    amount: int
    script_pubkey: bytes


@dataclass(frozen=True)
class Tx:
    version: int
    locktime: int
    inputs: tuple
    outputs: tuple


def u32(value):
    return value.to_bytes(4, "little")


def u64(value):
    return value.to_bytes(8, "little")


def compact_size(value):
    if value < 253:
        return bytes([value])
    if value <= 0xffff:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= 0xffffffff:
        return b"\xfe" + u32(value)
    return b"\xff" + u64(value)


def tagged_hash(tag, data):
    prefix = sha256(tag).digest()
    return sha256(prefix + prefix + data).digest()


def leaf_hash(version, script):
    return tagged_hash(b"TapLeaf", bytes([version]) + compact_size(len(script)) + script)


def merkle_root(leaf, path):
    node = leaf
    for sibling in path:
        node = tagged_hash(b"TapBranch", min(node, sibling) + max(node, sibling))
    return node


def script_pubkey(root):
    return b"\x52\x20" + root


def sig_msg(tx, input_index, ext_flag):
    """BIP 341 SigMsg for SIGHASH_DEFAULT (hash_type 0x00) without annex."""
    def outpoints():
        return b"".join(i.txid + u32(i.vout) for i in tx.inputs)

    def with_length(script):
        return compact_size(len(script)) + script

    return b"".join((
        b"\x00", u32(tx.version), u32(tx.locktime),
        sha256(outpoints()).digest(),
        sha256(b"".join(u64(i.amount) for i in tx.inputs)).digest(),
        sha256(b"".join(with_length(i.script_pubkey) for i in tx.inputs)).digest(),
        sha256(b"".join(u32(i.sequence) for i in tx.inputs)).digest(),
        sha256(b"".join(u64(o.amount) + with_length(o.script_pubkey) for o in tx.outputs)).digest(),
        bytes([ext_flag * 2]), u32(input_index),
    ))


def signing_preimage(tx, input_index, leaf):
    # Epoch 0x00 || SigMsg(0x00, 1) || tapleaf_hash || key_version || codesep_pos
    return b"\x00" + sig_msg(tx, input_index, 1) + leaf + b"\x00" + b"\xff" * 4


def digest(tx, input_index, leaf, tag=SIGHASH_TAG):
    return tagged_hash(tag, signing_preimage(tx, input_index, leaf))


def serialize_witness(items):
    return compact_size(len(items)) + b"".join(compact_size(len(item)) + item for item in items)


def signature_elements(leaf_version, signature):
    if leaf_version != LEAF_CHUNKED:
        return [signature]
    return [signature[i:i + CHUNK_SIZE] for i in range(0, len(signature), CHUNK_SIZE)]


def evaluate(witness, tx, input_index, verify, skip=frozenset()):
    """Return ("accept", None), ("reject", rule) or ("outside-spec", rule).

    PLACEHOLDER (fail-first step): concatenates the stack and checks the signature only.
    """
    data, items = witness, []

    def take(size):
        nonlocal data
        part, data = data[:size], data[size:]
        return part

    def read_size():
        first = int.from_bytes(take(1), "little")
        return first if first < 253 else int.from_bytes(take(1 << (first - 252)), "little")

    for _ in range(read_size()):
        items.append(take(read_size()))
    if len(items) < 2:
        return "reject", "R12"
    control, script = items.pop(), items.pop()
    leaf = leaf_hash(control[0] & 0xfe if control else 0, script)
    name = SUITES.get(script[0] if script else 0, SUITES[0x01])[0]
    if not verify(name, script[1:33], digest(tx, input_index, leaf), b"".join(items)):
        return "reject", "R12"
    return "accept", None
