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


INT32_MIN = -(1 << 31)
INT32_MAX = (1 << 31) - 1


def i32(value):
    if isinstance(value, bool) or not isinstance(value, int) or not (INT32_MIN <= value <= INT32_MAX):
        raise ValueError(f"int32 out of range: {value}")
    return value.to_bytes(4, "little", signed=True)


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
        b"\x00", i32(tx.version), u32(tx.locktime),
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


def parse_witness(data, strict=True):
    """Return the stack items, or None if the serialization is invalid (rule R1).

    Lengths must be minimal CompactSize values, every length must fit in the remaining
    bytes and no byte may follow the last item. strict=False exists for mutation tests.
    """
    position = 0

    def take(size):
        nonlocal position
        if size > len(data) - position and strict:
            raise ValueError("truncated")
        part = data[position:position + size]
        position += size
        return part

    def read_size():
        first = int.from_bytes(take(1), "little")
        if first < 253:
            return first
        width = 1 << (first - 252)
        value = int.from_bytes(take(width), "little")
        if strict and value < {2: 253, 4: 0x10000, 8: 0x100000000}[width]:
            raise ValueError("non-minimal CompactSize")
        return value

    try:
        count = read_size()
        if count > len(data):  # every item needs at least its length byte
            raise ValueError("item count exceeds the data")
        items = [take(read_size()) for _ in range(count)]
    except ValueError:
        return None
    return None if strict and position != len(data) else items


def evaluate(witness, tx, input_index, verify, skip=frozenset()):
    """Apply the specification to one input.

    Return ("accept", None), ("reject", rule) or ("outside-spec", rule). "outside-spec" is
    not acceptance: the input is governed by other rules that this module does not evaluate.

    verify(parameter_set, public_key, message, signature) -> bool is the signature check.
    skip names rules to leave out and exists only to show that each rule is tested.
    """
    items = parse_witness(witness, strict="R1" not in skip)
    if items is None:
        return "reject", "R1"
    spk = tx.inputs[input_index].script_pubkey
    if "R2" not in skip and not (len(spk) == 34 and spk[:2] == b"\x52\x20"):
        return "outside-spec", "R2"
    root = spk[2:34]

    if "R3" not in skip and (len(items) < 2 or (len(items) == 2 and items[-1][:1] == b"\x50")):
        return "reject", "R3"
    annex = None
    if len(items) >= 3 and items[-1][:1] == bytes([ANNEX_TAG]):
        annex = items.pop()
    if len(items) < 2:  # only reachable when R3 is skipped
        return "reject", "R3"
    control, script = items.pop(), items.pop()

    well_formed = (len(control) - 1) % 32 == 0 and 1 <= len(control) <= 1 + 32 * MAX_PATH
    if not control or ("R4" not in skip and not well_formed):
        return "reject", "R4"
    if "R5" not in skip and not control[0] & 1:
        return "reject", "R5"
    version = control[0] & 0xfe
    leaf = leaf_hash(version, script)
    path = [control[i:i + 32] for i in range(1, len(control) - 31, 32)]
    if "R6" not in skip and merkle_root(leaf, path) != root:
        return "reject", "R6"

    if "D" not in skip and version not in (LEAF_SINGLE, LEAF_CHUNKED):
        return "outside-spec", "D"

    if "R7" not in skip and annex is not None:
        return "reject", "R7"
    if not script or ("R8" not in skip and len(script) != SCRIPT_SIZE):
        return "reject", "R8"
    if "R9" not in skip and script[0] not in SUITES:
        return "reject", "R9"
    name, size = SUITES.get(script[0], SUITES[0x01])

    lengths = [size]
    if version == LEAF_CHUNKED:
        full, last = divmod(size, CHUNK_SIZE)
        lengths = [CHUNK_SIZE] * full + ([last] if last else [])
    if "R10" not in skip and len(items) != len(lengths):
        return "reject", "R10"
    if "R11" not in skip and [len(item) for item in items] != lengths:
        return "reject", "R11"

    message = digest(tx, input_index, leaf)
    if "R12" not in skip and not verify(name, script[1:SCRIPT_SIZE], message, b"".join(items)):
        return "reject", "R12"
    return "accept", None
