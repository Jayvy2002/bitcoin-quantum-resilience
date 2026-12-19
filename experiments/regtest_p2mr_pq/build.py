"""Fetch, verify, patch and build Bitcoin Core v29.0 with the P2MR-PQ regtest prototype.

Linux only (tested on WSL2 Ubuntu 24.04, x86-64). Needs cmake >= 3.22, a C++20 compiler,
Boost headers, libevent, pkg-config and git. Everything is written under `--work`
(a directory outside the repository, or the ignored build/ directory):

    WORK/downloads/   hash-pinned archives (S40, S16)
    WORK/slhdsa-c/    extracted slhdsa-c sources compiled into bitcoind
    WORK/patched/     v29.0 + patches/bitcoin-core-v29.0-p2mr-pq-regtest.patch, and build/
    WORK/upstream/    unmodified v29.0, and build/ (bitcoind only)

    PYTHONPATH=experiments:protocol:cryptography python3 -m regtest_p2mr_pq.build --work DIR
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from . import pins


def fetch(archive, downloads):
    dest = downloads / archive["name"]
    if dest.is_file() and hashlib.sha256(dest.read_bytes()).hexdigest() == archive["sha256"]:
        print(f"{archive['sha256']}  {dest.name} (cached, {dest.stat().st_size} bytes)")
        return dest
    with urlopen(archive["url"], timeout=60) as response:
        data = response.read(archive["size"] + 1)
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != archive["size"] or digest != archive["sha256"]:
        raise SystemExit(f"{archive['name']}: got {len(data)} bytes, SHA-256 {digest}; refusing")
    with TemporaryDirectory(dir=downloads, prefix=".fetch-") as staging:
        staged = Path(staging) / archive["name"]
        staged.write_bytes(data)
        staged.replace(dest)
    print(f"{digest}  {dest.name} ({len(data)} bytes)")
    return dest


def extract(path, archive, dest):
    """Extract one archive into `dest`, refusing links and paths outside its root."""
    if dest.exists():
        shutil.rmtree(dest)
    with TemporaryDirectory(dir=dest.parent, prefix=".extract-") as staging:
        with tarfile.open(path) as tar:
            tar.extractall(staging, filter="data")
        (Path(staging) / archive["root"]).rename(dest)


def run(command, cwd=None, env=None, log=None):
    print("$ " + " ".join(str(c) for c in command), flush=True)
    if log is None:
        subprocess.run([str(c) for c in command], cwd=cwd, env=env, check=True)
        return
    with open(log, "ab") as handle:
        result = subprocess.run([str(c) for c in command], cwd=cwd, env=env, stdout=handle,
                                stderr=subprocess.STDOUT)
    if result.returncode:
        raise SystemExit(f"command failed ({result.returncode}); see {log}")


def tool_version(command):
    try:
        return subprocess.run(command, capture_output=True, text=True, check=True).stdout.splitlines()[0]
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    parser.add_argument("--skip-upstream", action="store_true", help="do not build unmodified v29.0")
    parser.add_argument("--driver-only", action="store_true",
                        help="patched tree: build only the differential driver (no bitcoind, no tests)")
    args = parser.parse_args()
    if platform.system() != "Linux":
        raise SystemExit("Linux only")
    work = args.work.resolve()
    downloads = work / "downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, CCACHE_BASEDIR=str(work), GIT_CEILING_DIRECTORIES=str(work))

    core = fetch(pins.BITCOIN_ARCHIVE, downloads)
    slhdsa = fetch(pins.SLHDSA_ARCHIVE, downloads)
    extract(slhdsa, pins.SLHDSA_ARCHIVE, work / "slhdsa-c")
    trees = [("patched", True)] + ([] if args.skip_upstream or args.driver_only else [("upstream", False)])
    info = {"bitcoin_core": {"tag": pins.BITCOIN_TAG, "commit": pins.BITCOIN_COMMIT,
                             "archive_sha256": pins.BITCOIN_ARCHIVE["sha256"]},
            "slhdsa_c": {"commit": pins.SLHDSA_COMMIT, "archive_sha256": pins.SLHDSA_ARCHIVE["sha256"]},
            "patch_sha256": sha256_file(pins.PATCH),
            "host": {"system": platform.platform(), "machine": platform.machine(), "cpus": os.cpu_count(),
                     "compiler": tool_version(["c++", "--version"]), "cmake": tool_version(["cmake", "--version"])},
            "binaries": {}}
    for name, patched in trees:
        source = work / name / "src"
        build = work / name / "build"
        log = work / f"build-{name}.log"
        log.write_bytes(b"")
        source.parent.mkdir(exist_ok=True)
        extract(core, pins.BITCOIN_ARCHIVE, source)
        options = list(pins.CMAKE_OPTIONS)
        targets = ["bitcoind"]
        if patched:
            run(["git", "apply", "--check", "--verbose", pins.PATCH], cwd=source, env=env)
            run(["git", "apply", pins.PATCH], cwd=source, env=env)
            options.append(f"-DBQR_SLHDSA_C_DIR={work / 'slhdsa-c'}")
            if args.driver_only:
                options += ["-DBUILD_DAEMON=OFF", "-DBUILD_TESTS=OFF"]
                targets = ["bqr-p2mr-pq-check"]
            else:
                options.append("-DBUILD_TESTS=ON")
                targets = ["bitcoind", "test_bitcoin", "bqr-p2mr-pq-check"]
        else:
            options.append("-DBUILD_TESTS=OFF")
        run(["cmake", "-S", source, "-B", build, *options], env=env, log=log)
        # "all" also builds the univalue and secp256k1 test programs that ctest runs;
        # the driver is EXCLUDE_FROM_ALL and is named on its own.
        build_targets = targets if args.driver_only or not patched else ["all", "bqr-p2mr-pq-check"]
        run(["cmake", "--build", build, f"-j{args.jobs}", "--target", *build_targets], env=env, log=log)
        for target in targets:
            binary = build / "bin" / target
            info["binaries"][f"{name}/{target}"] = {"path": str(binary.relative_to(work)),
                                                     "sha256": sha256_file(binary)}
            print(f"{sha256_file(binary)}  {binary.relative_to(work)}")
    (work / "build-info.json").write_text(json.dumps(info, indent=1, sort_keys=True) + "\n")
    print(f"wrote {work / 'build-info.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
