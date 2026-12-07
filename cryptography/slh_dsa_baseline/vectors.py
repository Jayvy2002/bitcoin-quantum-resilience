"""Reader for pinned ACVP sample vectors."""

import hashlib
import json
import re


def decode_hex(value):
    if type(value) is not str or len(value) % 2 or re.fullmatch(r"[0-9a-fA-F]*", value) is None:
        raise ValueError("invalid ACVP hex encoding")
    return bytes.fromhex(value)


def read_vectors(path, digest, mode):
    payload = path.read_bytes()
    if hashlib.sha256(payload).hexdigest() != digest:
        raise ValueError(f"{path.name}: unexpected SHA-256")
    vectors = json.loads(payload)
    if (vectors["algorithm"], vectors["revision"], vectors["mode"],
            vectors["vsId"], vectors["isSample"]) != ("SLH-DSA", "FIPS205", mode, 53, True):
        raise ValueError(f"{path.name}: unexpected vector identity")
    return vectors


def index_ids(records, field):
    indexed = {}
    for record in records:
        identifier = record[field]
        if identifier in indexed:
            raise ValueError(f"duplicate {field}: {identifier}")
        indexed[identifier] = record
    return indexed


def pair_cases(prompt, expected):
    groups = index_ids(prompt["testGroups"], "tgId")
    answers = index_ids(expected["testGroups"], "tgId")
    if groups.keys() != answers.keys():
        raise ValueError("unmatched group IDs")
    for group_id, group in groups.items():
        cases = index_ids(group["tests"], "tcId")
        results = index_ids(answers[group_id]["tests"], "tcId")
        if cases.keys() != results.keys():
            raise ValueError(f"group {group_id}: unmatched case IDs")
        for case_id, case in cases.items():
            yield group, case, results[case_id]
