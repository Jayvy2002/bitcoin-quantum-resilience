"""Serialization for the R04 illustrative single-leaf witness."""


def compact_size(value):
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("CompactSize requires an unsigned 64-bit integer")
    if value < 253:
        return bytes([value])
    if value <= 0xffff:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= 0xffffffff:
        return b"\xfe" + value.to_bytes(4, "little")
    return b"\xff" + value.to_bytes(8, "little")


def serialize_witness(signature, public_key):
    # One-byte placeholder script and a depth-zero P2MR-shaped control block.
    items = (signature, public_key, b"\xac", b"\xc1")
    return compact_size(len(items)) + b"".join(compact_size(len(item)) + item for item in items)
