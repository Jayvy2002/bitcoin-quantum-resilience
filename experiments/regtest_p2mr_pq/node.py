"""Isolated regtest bitcoind launcher and JSON-RPC client.

Isolation rules (ADR 0003, experiments/README.md): regtest only, a fresh temporary data
directory, no P2P connection or listening socket, no DNS or fixed seeds, no address
discovery, ephemeral loopback ports, an empty configuration file, HOME pointed at the
temporary directory, and cookie authentication read from that directory only. No wallet
is compiled in. Nothing here reads a user data directory or RPC credentials.
"""

import base64
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time

ISOLATION_ARGS = (
    "-regtest", "-noconnect", "-listen=0", "-dnsseed=0", "-fixedseeds=0", "-discover=0",
    "-natpmp=0", "-onlynet=ipv4", "-i2pacceptincoming=0", "-rpcbind=127.0.0.1",
    "-rpcallowip=127.0.0.1", "-server=1", "-printtoconsole=0", "-blockfilterindex=0",
    "-persistmempool=0",
)
# Option names a caller may never set or negate: chains, peers, proxies, external
# configuration, credentials, ports, and every isolation option above.
FORBIDDEN_NAMES = frozenset((
    "chain", "regtest", "testnet", "testnet4", "signet", "signetchallenge", "signetseednode",
    "connect", "addnode", "seednode", "proxy", "onion", "listenonion", "conf", "includeconf",
    "datadir", "blocksdir", "rpcuser", "rpcpassword", "rpcauth", "rpccookiefile", "rpcbind",
    "rpcallowip", "bind", "whitebind", "whitelist", "externalip", "i2psam", "torcontrol",
    "torpassword", "port", "rpcport", "listen", "dnsseed", "fixedseeds", "discover", "natpmp",
    "onlynet", "i2pacceptincoming", "server", "networkactive", "p2mrpqregtest", "settings",
))


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def option_name(arg):
    """'-noconnect=1' -> 'connect'; '-port=1' -> 'port'."""
    name = arg.lstrip("-").split("=", 1)[0]
    return name[2:] if name.startswith("no") and name[2:] in FORBIDDEN_NAMES else name


def check_extra_args(extra):
    for arg in extra:
        if not arg.startswith("-") or option_name(arg) in FORBIDDEN_NAMES:
            raise ValueError(f"refused bitcoind option: {arg}")


def bitcoind_command(binary, datadir, port, rpcport, p2mr, extra=()):
    """Full argument list; `datadir` must be a fresh directory under the system temp dir."""
    datadir = Path(datadir).resolve()
    if Path(tempfile.gettempdir()).resolve() not in datadir.parents:
        raise ValueError(f"data directory must be under {tempfile.gettempdir()}: {datadir}")
    check_extra_args(extra)
    args = [str(binary), f"-datadir={datadir}", f"-conf={datadir / 'bitcoin.conf'}",
            *ISOLATION_ARGS, f"-port={port}", f"-rpcport={rpcport}"]
    if p2mr:
        args.append("-p2mrpqregtest=1")
    return args + list(extra)


class RPCError(Exception):
    def __init__(self, error):
        super().__init__(f"{error.get('code')}: {error.get('message')}")
        self.code, self.message = error.get("code"), error.get("message", "")


def executable(program):
    """A program given with a directory (`./x`, `bin/x`) as an absolute path; a bare name
    (`strace`) unchanged, so that it is still looked up in PATH."""
    program = str(program)
    separators = (os.sep, os.altsep) if os.altsep else (os.sep,)
    return str(Path(program).resolve()) if any(s in program for s in separators) else program


class Node:
    """One bitcoind process in its own temporary directory.

    bitcoind runs with its temporary directory as working directory, so every path given
    here is resolved when the node is created: a relative `binary`, strace log or strace
    program keeps the meaning it had in the caller's working directory.
    """

    def __init__(self, binary, name, p2mr, extra=(), strace=None, strace_bin="strace"):
        self.binary = Path(binary).resolve()
        self.name, self.p2mr, self.extra = name, p2mr, tuple(extra)
        self.strace = Path(strace).resolve() if strace else None
        self.strace_bin = executable(strace_bin)
        self.tmp = Path(tempfile.mkdtemp(prefix=f"bqr-r10-{name}-"))
        self.datadir = self.tmp / "data"
        self.home = self.tmp / "home"
        self.port, self.rpcport = free_port(), free_port()
        self.process = None

    def start(self):
        self.datadir.mkdir()
        self.home.mkdir()
        (self.datadir / "bitcoin.conf").write_text("")  # empty: nothing read from elsewhere
        command = bitcoind_command(self.binary, self.datadir, self.port, self.rpcport, self.p2mr,
                                   self.extra)
        if self.strace:
            command = [self.strace_bin, "-f", "-qq", "-s", "4096", "-e", "trace=%file,%network", "-o", str(self.strace),
                       *command]
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.home), "LC_ALL": "C",
               "TMPDIR": str(self.tmp)}
        self.process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.PIPE, cwd=self.tmp)
        deadline = time.time() + 60
        while time.time() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"bitcoind exited: {self.process.stderr.read().decode()}")
            try:
                self.call("getblockcount")
                return self
            except (OSError, RPCError, FileNotFoundError):
                time.sleep(0.2)
        raise RuntimeError("bitcoind did not start")

    def call(self, method, *params):
        cookie = (self.datadir / "regtest" / ".cookie").read_text()
        connection = http.client.HTTPConnection("127.0.0.1", self.rpcport, timeout=600)
        body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method, "params": list(params)})
        auth = base64.b64encode(cookie.encode()).decode()
        try:
            connection.request("POST", "/", body, {"Authorization": f"Basic {auth}",
                                                   "Content-Type": "application/json"})
            reply = json.loads(connection.getresponse().read())
        finally:
            connection.close()
        if reply.get("error"):
            raise RPCError(reply["error"])
        return reply["result"]

    def rpc_error(self, method, *params):
        """Return the RPC error message of a call expected to fail."""
        try:
            result = self.call(method, *params)
        except RPCError as error:
            return error.message
        raise AssertionError(f"{method} unexpectedly succeeded: {result}")

    def debug_log(self):
        return (self.datadir / "regtest" / "debug.log").read_text(errors="replace")

    def stop(self):
        if self.process and self.process.poll() is None:
            try:
                self.call("stop")
            except (OSError, RPCError):
                self.process.terminate()
            self.process.wait(timeout=120)

    def cleanup(self):
        self.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)


WRITE_CALLS = frozenset(("creat", "mkdir", "mkdirat", "rename", "renameat", "renameat2", "unlink",
                         "unlinkat", "truncate", "rmdir", "link", "linkat", "symlink", "symlinkat"))
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")
SYSTEM_READS = ("/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/", "/usr/share/", "/usr/local/lib/",
                "/etc/", "/proc/", "/sys/", "/dev/")
STAT_CALLS = frozenset(("stat", "stat64", "lstat", "lstat64", "newfstatat", "fstatat64", "statx"))
# RandAddStaticEnv() in Bitcoin Core v29.0 src/randomenv.cpp (AddPath, lines 362-366) hashes
# the stat() metadata of "/", ".", "/tmp", "/home" and "/proc" into its entropy pool at
# startup, whatever the data directory, HOME or working directory ("." is relative and so
# never matched here). A successful stat of exactly one of these paths reads no file content
# and lists no directory; any other call on them, or on a path below them, is still audited.
ENTROPY_STAT_PATHS = frozenset(("/", "/tmp", "/home", "/proc"))


def _successful_calls(strace_log):
    """(call name, line) for each strace line whose system call did not fail."""
    for line in Path(strace_log).read_text(errors="replace").splitlines():
        if "= -1 " in line:
            continue  # the call failed: nothing was opened, written or connected
        match = re.match(r"(?:\d+\s+)?(\w+)\(", line)
        yield (match.group(1) if match else ""), line


def entropy_stats(strace_log):
    """The ENTROPY_STAT_PATHS that the node stat()ed (exempt from the read audit)."""
    return sorted({path for call, line in _successful_calls(strace_log) if call in STAT_CALLS
                   for path in re.findall(r'"(/[^"]*)"', line) if path in ENTROPY_STAT_PATHS})


def file_and_network_audit(strace_log, allowed_root):
    """Summarize an strace log of the node.

    Returns (writes_outside, reads_outside, inet_connects, inet_binds): absolute paths
    opened for writing (or created, renamed, removed) outside `allowed_root`, other
    absolute paths touched outside it and outside system locations, and the IPv4/IPv6
    addresses of successful connect() and bind() calls. A successful stat of exactly one of
    the ENTROPY_STAT_PATHS is not a read (see entropy_stats()).
    """
    root = str(Path(allowed_root).resolve())
    writes, reads, connects, binds = set(), set(), set(), set()
    for call, line in _successful_calls(strace_log):
        inside = lambda path: path == root or path.startswith(root + "/")  # noqa: E731
        paths = [p for p in re.findall(r'"(/[^"]*)"', line) if not inside(p)]
        if call in STAT_CALLS:
            paths = [p for p in paths if p not in ENTROPY_STAT_PATHS]
        writing = call in WRITE_CALLS or (
            call in ("open", "openat", "openat2") and any(flag in line for flag in WRITE_FLAGS))
        for path in paths:
            if writing:
                writes.add(path)
            elif not path.startswith(SYSTEM_READS):
                reads.add(path)
        for name, bucket in (("connect", connects), ("bind", binds)):
            if call == name:
                bucket.update(re.findall(r'inet_addr\("([^"]+)"\)', line))
                bucket.update("ipv6:" + a for a in re.findall(r'inet_pton\(AF_INET6, "([^"]+)"', line))
    return sorted(writes), sorted(reads), sorted(connects), sorted(binds)
