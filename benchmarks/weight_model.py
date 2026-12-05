"""Illustrative size arithmetic only; not a Bitcoin transaction serializer."""
import argparse
import json


def estimate(inputs, outputs, signature, pubkey=0, extra_witness=0, fee_rate=1):
    values = (inputs, outputs, signature, pubkey, extra_witness, fee_rate)
    if any(type(v) is not int or v < 0 for v in values):
        raise ValueError("arguments must be nonnegative integers")
    if inputs < 1 or outputs < 1 or inputs > 252 or outputs > 252:
        raise ValueError("model supports 1–252 inputs and outputs")
    # Fixed illustrative stripped lengths: version/locktime/counts, 41 B input,
    # 43 B output. extra_witness includes all per-input encoding/script overhead.
    stripped = 10 + 41 * inputs + 43 * outputs
    witness = 2 + inputs * (signature + pubkey + extra_witness)
    weight = 4 * stripped + witness
    vsize = (weight + 3) // 4
    per_block = 4_000_000 // weight
    return {"stripped_bytes": stripped, "witness_bytes": witness,
            "weight": weight, "vsize": vsize, "fee_sats": vsize * fee_rate,
            "homogeneous_tx_per_block_upper_bound": per_block,
            "illustrative_tps": per_block / 600}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs", type=int, default=2)
    p.add_argument("--outputs", type=int, default=2)
    p.add_argument("--signature", type=int, required=True)
    p.add_argument("--pubkey", type=int, default=0)
    p.add_argument("--extra-witness", type=int, default=0)
    p.add_argument("--fee-rate", type=int, default=1)
    args = p.parse_args()
    try:
        print(json.dumps(estimate(**vars(args)), indent=2))
    except ValueError as exc:
        p.error(str(exc))


if __name__ == "__main__":
    main()
