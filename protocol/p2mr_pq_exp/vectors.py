"""Deterministic generator and checker for the experimental P2MR post-quantum vectors.

All keys, outpoints and amounts are synthetic and derived from public labels. Never use
any value from these files outside an isolated regtest or an offline test.

    export PYTHONPATH=protocol:cryptography
    python3 -m p2mr_pq_exp.vectors generate --out FILE [--backend reference|openssl]
    python3 -m p2mr_pq_exp.vectors check FILE [--backends reference,openssl]
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from . import rules

FORMAT = "bqr-p2mr-pq-regtest-vectors/v0"
SEED_LABEL = "bqr-p2mr-pq-regtest-v0"
WORK = Path("build/r04")


def synth(label, size=32):
    """Synthetic public bytes: SHA-256 of a published label, truncated."""
    return sha256(f"{SEED_LABEL}/{label}".encode()).digest()[:size]


# --- transaction <-> JSON -------------------------------------------------------------

def tx_to_json(tx):
    return {
        "version": tx.version, "locktime": tx.locktime,
        "inputs": [{"txid": i.txid.hex(), "vout": i.vout, "sequence": i.sequence, "amount": i.amount,
                    "script_pubkey": i.script_pubkey.hex()} for i in tx.inputs],
        "outputs": [{"amount": o.amount, "script_pubkey": o.script_pubkey.hex()} for o in tx.outputs],
    }


def tx_from_json(data):
    return rules.Tx(
        data["version"], data["locktime"],
        tuple(rules.TxIn(bytes.fromhex(i["txid"]), i["vout"], i["sequence"], i["amount"],
                         bytes.fromhex(i["script_pubkey"])) for i in data["inputs"]),
        tuple(rules.TxOut(o["amount"], bytes.fromhex(o["script_pubkey"])) for o in data["outputs"]),
    )


def synthetic_tx(spk):
    """Two inputs locked to the same scriptPubKey, two outputs; input 1 is the one spent."""
    inputs = tuple(rules.TxIn(synth(f"prevout/{n}"), n, 0xfffffffd, 100_000, spk) for n in range(2))
    outputs = (rules.TxOut(150_000, rules.script_pubkey(synth("destination"))),
               rules.TxOut(49_000, b"\x00\x14" + synth("change", 20)))
    return rules.Tx(2, 0, inputs, outputs)


# --- materialization --------------------------------------------------------------------

def base_state(doc, case):
    signature = bytes.fromhex(doc["signatures"][case["signature_id"]]["signature"])
    items = rules.signature_elements(case["leaf_version"], signature)
    items += [bytes.fromhex(case["script"]), bytes.fromhex(case["control_block"])]
    return {"items": items, "tx": tx_to_json(tx_from_json(case["tx"])), "input_index": case["input_index"]}


def recommit(state, version=None, script=None):
    """Replace the leaf and commit the spent output to it, keeping the Merkle path."""
    items = state["items"]
    if script is not None:
        items[-2] = script
    control = items[-1]
    if version is not None:
        control = bytes([version | 1]) + control[1:]
        items[-1] = control
    path = [control[i:i + 32] for i in range(1, len(control), 32)]
    root = rules.merkle_root(rules.leaf_hash(control[0] & 0xfe, items[-2]), path)
    state["tx"]["inputs"][state["input_index"]]["script_pubkey"] = rules.script_pubkey(root).hex()


def apply_op(doc, case, state, op):
    items, name = state["items"], op["op"]
    if name == "flip":
        value = bytearray(items[op["item"]])
        value[op["byte"]] ^= op.get("mask", 1)
        items[op["item"]] = bytes(value)
    elif name == "set_item":
        items[op["item"]] = bytes.fromhex(op["hex"])
    elif name == "truncate_item":
        items[op["item"]] = items[op["item"]][:-op["count"]]
    elif name == "append_bytes":
        items[op["item"]] += bytes.fromhex(op["hex"])
    elif name == "remove_item":
        del items[op["item"]]
    elif name == "insert_item":
        items.insert(op["index"] if op["index"] >= 0 else len(items) + op["index"] + 1,
                     bytes.fromhex(op["hex"]))
    elif name == "shift_boundary":
        left, right, count = items[op["item"]], items[op["item"] + 1], op["count"]
        items[op["item"]], items[op["item"] + 1] = left[:-count], left[-count:] + right
    elif name == "swap_items":
        a, b = op["a"], op["b"]
        items[a], items[b] = items[b], items[a]
    elif name == "join_items":
        items[op["item"]:op["item"] + 2] = [items[op["item"]] + items[op["item"] + 1]]
    elif name == "split_item":
        value = items[op["item"]]
        items[op["item"]:op["item"] + 1] = [value[:op["at"]], value[op["at"]:]]
    elif name == "use_signature":
        signature = bytes.fromhex(doc["signatures"][op["signature_id"]]["signature"])
        items[:-2] = rules.signature_elements(case["leaf_version"], signature)
    elif name == "set_tx":
        target = state["tx"]
        for key in op["path"][:-1]:
            target = target[key]
        target[op["path"][-1]] = op["value"]
    elif name == "add_output":
        state["tx"]["outputs"].append({"amount": op["amount"], "script_pubkey": op["script_pubkey"]})
    elif name == "set_input_index":
        state["input_index"] = op["value"]
    elif name == "recommit":
        recommit(state, op.get("leaf_version"),
                 bytes.fromhex(op["script"]) if "script" in op else None)
    else:
        raise ValueError(f"unknown operation {name}")


WIRE_OPS = ("drop_tail", "append_witness", "noncanonical_count", "noncanonical_item_length")


def materialize(doc, case, ops=()):
    """Return (serialized witness stack, transaction, input index) for a case plus mutations."""
    state = base_state(doc, case)
    for op in ops:
        if op["op"] not in WIRE_OPS:
            apply_op(doc, case, state, op)
    witness = rules.serialize_witness(state["items"])
    for op in ops:
        if op["op"] == "drop_tail":
            witness = witness[:-op["count"]]
        elif op["op"] == "append_witness":
            witness += bytes.fromhex(op["hex"])
        elif op["op"] == "noncanonical_count":
            # One-byte count re-encoded in the three-byte form.
            witness = b"\xfd" + witness[0].to_bytes(2, "little") + witness[1:]
        elif op["op"] == "noncanonical_item_length":
            # Length of the last item (a control block shorter than 253 bytes).
            size = len(state["items"][-1])
            head = witness[:-size - 1]
            witness = head + b"\xfd" + size.to_bytes(2, "little") + state["items"][-1]
    return witness, tx_from_json(state["tx"]), state["input_index"]


# --- generation -------------------------------------------------------------------------

def make_key(signer, suite_id, label):
    name = rules.SUITES[suite_id][0]
    seeds = {part: synth(f"{label}/{part}", 16) for part in ("sk_seed", "sk_prf", "pk_seed")}
    public_key, secret_key = signer.keygen(name, **seeds)
    record = {"suite_id": suite_id, "parameter_set": name,
              **{part: value.hex() for part, value in seeds.items()}, "public_key": public_key.hex()}
    return record, secret_key


def generate(signer):
    """Build the vector document. `signer` provides keygen() and deterministic sign()."""
    keys, secrets = {}, {}
    for key_id, suite_id in (("k128s", 1), ("k128f", 2), ("k128s-other", 1)):
        keys[key_id], secrets[key_id] = make_key(signer, suite_id, f"key/{key_id}")

    signatures, valid = {}, []

    def sign(signature_id, key_id, message, tag):
        signature = signer.sign(keys[key_id]["parameter_set"], secrets[key_id], message)
        signatures[signature_id] = {"key": key_id, "tag": tag.decode(), "digest": message.hex(),
                                    "signature": signature.hex()}

    def script_for(key_id):
        return bytes([keys[key_id]["suite_id"]]) + bytes.fromhex(keys[key_id]["public_key"])

    def add_valid(case_id, key_id, version, path=()):
        script = script_for(key_id)
        leaf = rules.leaf_hash(version, script)
        root = rules.merkle_root(leaf, path)
        tx = synthetic_tx(rules.script_pubkey(root))
        message = rules.digest(tx, 1, leaf)
        sign(f"sig-{case_id}", key_id, message, rules.SIGHASH_TAG)
        case = {"id": case_id, "key": key_id, "leaf_version": version, "script": script.hex(),
                "control_block": (bytes([version | 1]) + b"".join(path)).hex(),
                "merkle_root": root.hex(), "tx": tx_to_json(tx), "input_index": 1,
                "sighash": message.hex(), "signature_id": f"sig-{case_id}"}
        valid.append(case)
        return case, tx, leaf

    single, chunked = rules.LEAF_SINGLE, rules.LEAF_CHUNKED
    _, tx_e1, leaf_e1 = add_valid("E1-128s-m0", "k128s", single)
    add_valid("E1-128f-m0", "k128f", single)
    add_valid("E2-128s-m0", "k128s", chunked)
    add_valid("E2-128f-m0", "k128f", chunked)
    # One two-leaf tree holding the same key under both leaf versions.
    script = script_for("k128s")
    add_valid("E1-128s-m1", "k128s", single, (rules.leaf_hash(chunked, script),))
    add_valid("E2-128s-m1", "k128s", chunked, (rules.leaf_hash(single, script),))
    # A signature over the BIP 342 tag instead of the experimental tag (domain separation).
    sign("sig-tapsighash-tag", "k128s", rules.digest(tx_e1, 1, leaf_e1, b"TapSighash"), b"TapSighash")

    doc = {
        "format": FORMAT,
        "notice": "Synthetic experimental regtest vectors. Not a consensus specification. "
                  "No constant is assigned. Never use these keys or outputs for funds.",
        "seed_label": SEED_LABEL,
        "keys": keys,
        "signatures": signatures,
        "valid": valid,
        "invalid": [],
    }
    for case in valid:
        witness, _, _ = materialize(doc, case)
        case["witness_bytes"] = len(witness)
        case["witness_sha256"] = sha256(witness).hexdigest()

    cases = {case["id"]: case for case in valid}

    def invalid(case_id, base, rule, why, *ops, expect="reject"):
        witness, _, _ = materialize(doc, cases[base], ops)
        doc["invalid"].append({"id": case_id, "base": base, "expect": expect, "rule": rule, "why": why,
                               "ops": list(ops), "witness_sha256": sha256(witness).hexdigest()})

    def op(name, **fields):
        return {"op": name, **fields}

    s, sf, c, cf = "E1-128s-m0", "E1-128f-m0", "E2-128s-m0", "E2-128f-m0"
    s1, c1 = "E1-128s-m1", "E2-128s-m1"
    base_script = bytes.fromhex(cases[s]["script"])
    annex = "50aabb"

    invalid("truncated-last-byte", s, "R1", "witness ends early", op("drop_tail", count=1))
    invalid("truncated-mid-signature", s, "R1", "witness ends inside the signature",
            op("drop_tail", count=4000))
    invalid("trailing-byte", s, "R1", "byte after the last item", op("append_witness", hex="00"))
    invalid("noncanonical-count", s, "R1", "item count in a non-minimal CompactSize",
            op("noncanonical_count"))
    invalid("noncanonical-item-length", c, "R1", "item length in a non-minimal CompactSize",
            op("noncanonical_item_length"))

    invalid("witness-v1-output", s, "R2", "spent output is not OP_2 <32 bytes>",
            op("set_tx", path=["inputs", 1, "script_pubkey"], value="51" + cases[s]["tx"]["inputs"][1]
               ["script_pubkey"][2:]), expect="outside-spec")

    invalid("single-item", s, "R3", "only one witness item",
            op("remove_item", item=0), op("remove_item", item=0))
    invalid("two-items-with-annex", s, "R3", "exactly two items and the last starts with 0x50",
            op("remove_item", item=0), op("set_item", item=1, hex=annex))

    invalid("control-block-extra-byte", s, "R4", "length is not 1 + 32m",
            op("append_bytes", item=-1, hex="00"))
    invalid("control-block-m129", s, "R4", "Merkle path longer than 128",
            op("append_bytes", item=-1, hex="00" * 32 * 129))
    invalid("control-block-empty", s, "R4", "empty control block", op("set_item", item=-1, hex=""))

    invalid("control-bit-zero", s, "R5", "low bit of the control byte is 0", op("flip", item=-1, byte=0))

    invalid("unexpected-leaf-version-c0", s, "R6", "revealed version 0xc0 is not the committed one",
            op("set_item", item=-1, hex="c1"))
    invalid("leaf-version-e2-on-e1", s, "R6", "revealed version 0xfc, committed 0xfa",
            op("set_item", item=-1, hex="fd"))
    invalid("public-key-changed", s, "R6", "script differs from the committed leaf",
            op("flip", item=-2, byte=5))
    invalid("merkle-path-changed", s1, "R6", "sibling hash altered", op("flip", item=-1, byte=1))

    invalid("committed-undefined-version-fe", s, "D",
            "output commits to a version outside this specification (BIP 360 success rule remains)",
            op("recommit", leaf_version=0xfe), expect="outside-spec")
    invalid("committed-tapscript-c0", s, "D", "output commits to 0xc0: BIP 342 applies, not this spec",
            op("recommit", leaf_version=0xc0), expect="outside-spec")

    invalid("annex-on-e1", s, "R7", "annex present", op("insert_item", index=-1, hex=annex))
    invalid("annex-on-e2", c, "R7", "annex present", op("insert_item", index=-1, hex=annex))

    invalid("leaf-script-34-bytes", s, "R8", "leaf script has a trailing byte",
            op("recommit", script=(base_script + b"\x00").hex()))
    invalid("leaf-script-no-suite", s, "R8", "leaf script is the bare 32-byte key",
            op("recommit", script=base_script[1:].hex()))
    invalid("leaf-script-empty", s, "R8",
            "empty leaf script committed under E1 (requires 33 bytes)",
            op("recommit", script=""))

    invalid("unknown-suite-00", s, "R9", "suite identifier 0x00",
            op("recommit", script="00" + base_script[1:].hex()))
    invalid("unknown-suite-03", s, "R9", "suite identifier 0x03",
            op("recommit", script="03" + base_script[1:].hex()))

    invalid("e1-extra-empty-item", s, "R10", "two stack items", op("insert_item", index=0, hex=""))
    invalid("e1-no-signature-item", s, "R10", "empty initial stack", op("remove_item", item=0))
    invalid("e1-split-signature", s, "R10", "chunked encoding under the single-element leaf",
            op("split_item", item=0, at=520))
    invalid("e2-chunk-missing", c, "R10", "one chunk removed", op("remove_item", item=3))
    invalid("e2-extra-empty-chunk", c, "R10", "extra empty chunk", op("insert_item", index=16, hex=""))
    invalid("e2-chunks-joined", c, "R10", "two chunks merged", op("join_items", item=0))
    invalid("e2-unchunked-signature", c, "R10", "one large element under the chunked leaf",
            *[op("join_items", item=0) for _ in range(15)])

    invalid("e1-signature-short", s, "R11", "signature one byte short",
            op("truncate_item", item=0, count=1))
    invalid("e1-signature-hashtype-byte", s, "R11", "appended sighash byte (SIGHASH_ALL)",
            op("append_bytes", item=0, hex="01"))
    invalid("e1-signature-empty", s, "R11", "empty signature element", op("set_item", item=0, hex=""))
    invalid("e1-128f-signature-long", sf, "R11", "signature one byte long",
            op("append_bytes", item=0, hex="00"))
    invalid("e1-suite-confusion", s, "R11", "128s signature under a leaf declaring 128f",
            op("recommit", script="02" + base_script[1:].hex()))
    invalid("e2-boundary-shifted", c, "R11", "chunk boundary moved by one byte",
            op("shift_boundary", item=0, count=1))
    invalid("e2-128f-boundary-shifted", cf, "R11", "chunk boundary moved by one byte",
            op("shift_boundary", item=31, count=1))
    invalid("e2-last-chunk-long", c, "R11", "last chunk one byte long",
            op("append_bytes", item=15, hex="00"))
    invalid("e2-last-chunk-short", c, "R11", "last chunk one byte short",
            op("truncate_item", item=15, count=1))

    invalid("signature-first-byte", s, "R12", "one bit of the signature flipped",
            op("flip", item=0, byte=0))
    invalid("signature-last-byte", sf, "R12", "one bit of the signature flipped",
            op("flip", item=0, byte=-1))
    invalid("e2-chunks-swapped", c, "R12", "two full chunks exchanged", op("swap_items", a=0, b=1))
    def flip_first_hex_byte(hex_value):
        raw = bytearray.fromhex(hex_value)
        raw[0] ^= 1
        return raw.hex()

    for case_id, why, path, value in (
            ("tx-version", "nVersion changed", ["version"], 3),
            ("tx-version-high-bit", "high-bit uint32 version changed (0xffffffff)", ["version"], 4294967295),
            ("tx-locktime", "nLockTime changed", ["locktime"], 1),
            ("output-amount", "output amount changed", ["outputs", 0, "amount"], 150_001),
            ("output-script", "output scriptPubKey changed", ["outputs", 1, "script_pubkey"],
             "0014" + "00" * 20),
            ("spent-amount", "amount of the spent output changed", ["inputs", 1, "amount"], 100_001),
            ("other-spent-amount", "amount of another spent output changed", ["inputs", 0, "amount"],
             100_001),
            ("other-spent-script", "scriptPubKey of another spent output changed",
             ["inputs", 0, "script_pubkey"], "5220" + "00" * 32),
            ("sequence", "nSequence changed", ["inputs", 1, "sequence"], 0xfffffffe),
            ("own-outpoint", "spent outpoint changed", ["inputs", 1, "vout"], 7),
            ("other-outpoint", "another outpoint changed", ["inputs", 0, "vout"], 7),
            ("own-txid", "txid of the spent outpoint changed", ["inputs", 1, "txid"],
             flip_first_hex_byte(cases[s]["tx"]["inputs"][1]["txid"])),
            ("other-txid", "txid of another outpoint changed", ["inputs", 0, "txid"],
             flip_first_hex_byte(cases[s]["tx"]["inputs"][0]["txid"]))):
        invalid(f"binding-{case_id}", s, "R12", why, op("set_tx", path=path, value=value))
    invalid("binding-added-output", s, "R12", "output appended",
            op("add_output", amount=1, script_pubkey="51"))
    invalid("binding-input-index", s, "R12", "signature moved to input 0 (same scriptPubKey)",
            op("set_input_index", value=0))
    other = bytes([1]) + bytes.fromhex(keys["k128s-other"]["public_key"])
    invalid("wrong-key", s, "R12", "output commits to a different public key",
            op("recommit", script=other.hex()))
    invalid("wrong-sighash-tag", s, "R12", "signature over the TapSighash-tagged digest",
            op("use_signature", signature_id="sig-tapsighash-tag"))
    invalid("replay-across-leaf-versions", c1, "R12", "E1 signature replayed on the E2 leaf of one tree",
            op("use_signature", signature_id="sig-E1-128s-m1"))
    invalid("replay-across-trees", s1, "R12", "signature from the depth-zero output of the same key",
            op("use_signature", signature_id="sig-E1-128s-m0"))
    return doc


def encode(doc):
    return (json.dumps(doc, indent=1) + "\n").encode("ascii")


# --- checking ---------------------------------------------------------------------------

def check(doc, verify, skip=frozenset()):
    """Return one message per vector whose outcome or recorded value differs."""
    problems = []
    cases = {}
    for case in doc["valid"]:
        cases[case["id"]] = case
        witness, tx, index = materialize(doc, case)
        leaf = rules.leaf_hash(case["leaf_version"], bytes.fromhex(case["script"]))
        if rules.digest(tx, index, leaf).hex() != case["sighash"]:
            problems.append(f"{case['id']}: recorded sighash differs")
        if (len(witness), sha256(witness).hexdigest()) != (case["witness_bytes"], case["witness_sha256"]):
            problems.append(f"{case['id']}: recorded witness differs")
        got = rules.evaluate(witness, tx, index, verify, skip)
        if got != ("accept", None):
            problems.append(f"{case['id']}: expected accept, got {got[0]} {got[1]}")
    for case in doc["invalid"]:
        witness, tx, index = materialize(doc, cases[case["base"]], case["ops"])
        if sha256(witness).hexdigest() != case["witness_sha256"]:
            problems.append(f"{case['id']}: recorded witness differs")
        got = rules.evaluate(witness, tx, index, verify, skip)
        if got != (case["expect"], case["rule"]):
            problems.append(f"{case['id']}: expected {case['expect']} {case['rule']}, "
                            f"got {got[0]} {got[1]}")
    return problems


class BackendSigner:
    """Deterministic signing with one of the pinned R04 libraries (Linux)."""

    def __init__(self, backend):
        self.backend = backend

    def keygen(self, parameter_set, sk_seed, sk_prf, pk_seed):
        return self.backend.keygen(parameter_set, sk_seed, sk_prf, pk_seed)

    def sign(self, parameter_set, secret_key, message):
        return self.backend.sign(parameter_set, secret_key, message, b"", None)


class ReplaySigner:
    """Returns keys and signatures recorded in a document, so that everything except the
    signature bytes can be regenerated without native libraries. Performs no cryptography."""

    def __init__(self, doc):
        self.keys = {(k["parameter_set"], k["sk_seed"]): k for k in doc["keys"].values()}
        self.signatures = {(doc["keys"][s["key"]]["sk_seed"], s["digest"]): s["signature"]
                           for s in doc["signatures"].values()}

    def keygen(self, parameter_set, sk_seed, sk_prf, pk_seed):
        record = self.keys[parameter_set, sk_seed.hex()]
        return bytes.fromhex(record["public_key"]), sk_seed

    def sign(self, parameter_set, secret_key, message):
        return bytes.fromhex(self.signatures[secret_key.hex(), message.hex()])


def recorded_oracle(doc):
    """Accepts exactly the recorded (parameter set, key, digest, signature) tuples.

    Not a signature verification: it lets the structural rules and the sighash be tested
    offline. Real verification is the `check` command with the pinned libraries."""
    known = {(doc["keys"][s["key"]]["parameter_set"], doc["keys"][s["key"]]["public_key"],
              s["digest"], s["signature"]) for s in doc["signatures"].values()}
    return lambda name, public_key, message, signature: (
        name, public_key.hex(), message.hex(), signature.hex()) in known


def load_backend(name, reference_lib):
    from slh_dsa_baseline import adapter
    if name == "reference":
        return adapter.Reference(reference_lib)
    from slh_dsa_baseline.openssl import OpenSSL
    return OpenSSL(WORK / "libcrypto.so.3")


def main():
    from slh_dsa_baseline import adapter
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("generate", "check"))
    parser.add_argument("file", nargs="?", type=Path, help="vector file to check")
    parser.add_argument("--out", type=Path, help="vector file to write")
    parser.add_argument("--backend", choices=("reference", "openssl"), default="reference")
    parser.add_argument("--backends", default="reference", help="comma-separated, for check")
    parser.add_argument("--reference-lib", type=Path, default=WORK / "libslhdsa.so")
    args = parser.parse_args()

    if args.action == "generate":
        if args.out is None:
            parser.error("generate needs --out")
        data = encode(generate(BackendSigner(load_backend(args.backend, args.reference_lib))))
        args.out.write_bytes(data)
        print(f"{sha256(data).hexdigest()}  {args.out} ({len(data)} bytes, signer={args.backend})")
        return 0
    if args.file is None:
        parser.error("check needs a file")
    doc = json.loads(args.file.read_bytes())
    failed = False
    for name in args.backends.split(","):
        if name not in ("reference", "openssl"):
            parser.error(f"unknown backend {name}")
        backend = load_backend(name, args.reference_lib)

        def verify(parameter_set, public_key, message, signature):
            return adapter.verify(backend, parameter_set, public_key, message, signature, b"")

        problems = check(doc, verify)
        for problem in problems:
            print(f"FAIL [{name}] {problem}")
        print(f"[{name}] {len(doc['valid'])} valid, {len(doc['invalid'])} invalid, "
              f"{len(problems)} mismatches")
        failed = failed or bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
