"""Fetch hash-pinned public inputs or build the two local libraries offline.

`--reference-only` limits either action to slhdsa-c (used by the CI fuzz job), and
`build --sanitizers` adds an AddressSanitizer/UBSan build of slhdsa-c for the fuzz harness.
"""

import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from urllib.request import urlopen


WORK = Path("build/r04")
REFERENCE = "4d41884ab277ad7511fdc54123744a565b79b9a1"
OPENSSL = "286ddeaac037533bbdce65b3c689e3f7ffebf0f6"
ACVP = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
ACVP_URL = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ACVP}/gen-val/json-files"

VECTOR_PINS = {
    ("keyGen", "prompt"): (32454, "20a6614abc77fb6e9a6046727e07eddcd1d49bfad6d9b2cd6b8f01b5e05c2dc6"),
    ("keyGen", "expectedResults"): (45192, "d3f5ba0b5e729b1dfe7907ef8fd600b6318e98c2879baec73dbad8c1e55ad092"),
    ("sigGen", "prompt"): (5570836, "b261941fdb250fa3f8613a1109b344d40fc96907afc327b0517780b387d4ed8a"),
    ("sigGen", "expectedResults"): (32595492, "4e0954ddcb751fd081ac46dcf96333cffb628ac6d1fcf1302804cd685b5cdeaf"),
    ("sigVer", "prompt"): (30579590, "42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad"),
    ("sigVer", "expectedResults"): (39216, "f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe"),
}
ARCHIVES = {
    "slhdsa-c.tar.gz": (
        f"https://codeload.github.com/pq-code-package/slhdsa-c/tar.gz/{REFERENCE}",
        2_000_000, "65ee67e78b341f0f258563b26c8b4167055f805ee2f0b4cef90a09c86cd70025",
    ),
    "openssl.tar.gz": (
        f"https://codeload.github.com/openssl/openssl/tar.gz/{OPENSSL}",
        80_000_000, "135c4c043db5d480d7dd4d3c0e96f0cb3cbee574e48c3cc505c540e65ffa1746",
    ),
}


def fetch(name, url, limit, digest):
    dest = WORK / name
    if dest.is_file() and hashlib.sha256(dest.read_bytes()).hexdigest() == digest:
        print(f"{digest}  {dest} (cached)")
        return
    with urlopen(url, timeout=30) as response:
        contents = response.read(limit + 1)
    if len(contents) > limit or hashlib.sha256(contents).hexdigest() != digest:
        raise ValueError(f"unexpected size or SHA-256 for {name}")
    with TemporaryDirectory(dir=WORK, prefix=".fetch-") as directory:
        staged = Path(directory) / name
        staged.write_bytes(contents)
        staged.replace(dest)
    print(f"{digest}  {dest}")


SANITIZER_FLAGS = ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined",
                   "-fno-sanitize-recover=all"]


def build(jobs, reference_only=False, sanitizers=False):
    archives = {}
    for name, (_, _, digest) in ARCHIVES.items():
        if reference_only and name != "slhdsa-c.tar.gz":
            continue
        path = (WORK / name).resolve()
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"unexpected SHA-256 for {name}")
        archives[name] = path

    with TemporaryDirectory(prefix="bqr-r04-") as directory:
        work = Path(directory)
        for path in archives.values():
            subprocess.run(["tar", "-xzf", str(path), "-C", directory], check=True, timeout=60)
        reference = work / f"slhdsa-c-{REFERENCE}"
        sources = sorted(source.name for source in reference.glob("*.c"))
        command = ["cc", "-std=c99", "-O3", "-fPIC", "-shared", *sources, "-o", "libslhdsa.so"]
        print(" ".join(command), flush=True)
        subprocess.run(command, cwd=reference, check=True, timeout=60)
        libraries = [reference / "libslhdsa.so"]
        if sanitizers:
            command = ["cc", "-std=c99", *SANITIZER_FLAGS, "-fPIC", "-shared", *sources,
                       "-o", "libslhdsa-asan.so"]
            print(" ".join(command), flush=True)
            subprocess.run(command, cwd=reference, check=True, timeout=120)
            libraries.append(reference / "libslhdsa-asan.so")
        if not reference_only:
            openssl = work / f"openssl-{OPENSSL}"
            with (WORK / "openssl-build.log").open("wb") as log:
                subprocess.run(["./Configure", "no-tests"], cwd=openssl, stdout=log,
                               stderr=subprocess.STDOUT, check=True, timeout=90)
                subprocess.run(["make", f"-j{jobs}", "build_libs"], cwd=openssl, stdout=log,
                               stderr=subprocess.STDOUT, check=True, timeout=480)
            libraries.append(openssl / "libcrypto.so.3")
        with TemporaryDirectory(dir=WORK, prefix=".build-") as staging:
            for library in libraries:
                shutil.copyfile(library, Path(staging) / library.name)
            for library in libraries:
                (Path(staging) / library.name).replace(WORK / library.name)
        print("Built " + " and ".join(library.name for library in libraries))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("fetch", "build"))
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--reference-only", action="store_true", help="only slhdsa-c (S16)")
    parser.add_argument("--sanitizers", action="store_true", help="also build libslhdsa-asan.so")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    WORK.mkdir(parents=True, exist_ok=True)
    if args.action == "build":
        build(args.jobs, args.reference_only, args.sanitizers)
    else:
        for name, pin in ARCHIVES.items():
            if not args.reference_only or name == "slhdsa-c.tar.gz":
                fetch(name, *pin)
        for (mode, kind), (size, digest) in VECTOR_PINS.items():
            if args.reference_only:
                break
            fetch(f"{mode}-{kind}.json", f"{ACVP_URL}/SLH-DSA-{mode}-FIPS205/{kind}.json",
                  size, digest)


if __name__ == "__main__":
    main()
