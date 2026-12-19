"""Offline checks of the isolated regtest prototype (issue #10, R10).

These run in CI without building Bitcoin Core: scope of the patch against v29.0, the
regtest-only switch, pin consistency, the isolation logic of the node launcher, the
serialization and differential harness, and the recorded evidence logs. The build,
the 69-vector differential against the compiled node and the functional regtest runs
are local (see experiments/regtest_p2mr_pq/README.md) and their logs are checked here.
"""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
for part in ("experiments", "protocol", "cryptography"):
    sys.path.insert(0, str(ROOT / part))
try:
    from p2mr_pq_exp import rules, vectors
    from regtest_p2mr_pq import differential, node, pins, txutil
    from slh_dsa_baseline import prepare
finally:
    del sys.path[:3]

PATCH_TEXT = pins.PATCH.read_text(encoding="utf-8")
DOC = json.loads((ROOT / "protocol/vectors/p2mr-pq-regtest-v0.json").read_bytes())
EVIDENCE = ROOT / "benchmarks"


def patch_files(text):
    """{path: (added lines, removed lines, hunk texts)} from a unified git diff."""
    files, current = {}, None
    for line in text.splitlines():
        match = re.match(r"diff --git a/(\S+) b/(\S+)$", line)
        if match:
            current = files.setdefault(match.group(2), ([], [], []))
            continue
        if current is None or line.startswith(("+++", "---")):
            continue
        if line.startswith("@@"):
            current[2].append(line + "\n")
        elif current[2]:
            current[2][-1] += line + "\n"
            if line.startswith("+"):
                current[0].append(line[1:])
            elif line.startswith("-"):
                current[1].append(line[1:])
    return files


FILES = patch_files(PATCH_TEXT)


def added(path):
    return "\n".join(FILES[path][0])


class PatchScope(unittest.TestCase):
    """The patch touches only the listed files and no monetary, PoW or weight rule."""

    def test_patch_is_labelled_experimental_regtest_only(self):
        header = PATCH_TEXT.split("diff --git", 1)[0]
        self.assertIn("EXPERIMENTAL, REGTEST-ONLY", header)
        self.assertIn(pins.BITCOIN_COMMIT, header)
        self.assertIn("-p2mrpqregtest=1", header)

    def test_patch_bytes_have_unix_line_endings(self):
        # A CR would be applied into the upstream sources and show up as trailing whitespace.
        self.assertNotIn(b"\r", pins.PATCH.read_bytes())

    def test_patch_touches_exactly_the_allowed_files(self):
        self.assertEqual(sorted(FILES), sorted(pins.PATCH_FILES))

    def test_no_monetary_pow_weight_or_network_identity_change(self):
        forbidden = ("GetBlockSubsidy", "nSubsidyHalvingInterval", "MAX_MONEY", "COINBASE_MATURITY",
                     "MAX_BLOCK_WEIGHT", "MAX_BLOCK_SIGOPS_COST", "WITNESS_SCALE_FACTOR",
                     "CheckProofOfWork", "GetNextWorkRequired", "powLimit", "nPowTarget",
                     "nMinimumChainWork", "defaultAssumeValid", "vSeeds", "nDefaultPort",
                     "pchMessageStart", "base58Prefixes", "bech32_hrp", "checkpointData",
                     "MAX_SCRIPT_ELEMENT_SIZE", "MAX_STACK_SIZE", "MAX_STANDARD_TX_WEIGHT",
                     "DEFAULT_MAX_MEMPOOL", "DUST_RELAY", "genesis")
        for path, (plus, minus, _) in FILES.items():
            if path.startswith("src/test/"):
                continue  # the new unit test asserts several of these constants unchanged
            for line in plus + minus:
                for word in forbidden:
                    self.assertNotIn(word, line, f"{path}: {line}")

    def test_only_four_upstream_lines_are_replaced(self):
        removed = sorted(line.strip() for _, (_, minus, _) in FILES.items() for line in minus)
        self.assertEqual(removed, sorted((
            "bool AreInputsStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs)",
            "bool AreInputsStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs);",
            "constexpr unsigned int scriptVerifyFlags = STANDARD_SCRIPT_VERIFY_FLAGS;",
            "if (m_pool.m_opts.require_standard && !AreInputsStandard(tx, m_view)) {",
        )))

    def test_switch_defaults_to_off_and_is_regtest_only(self):
        self.assertIn("bool bqr_p2mr_pq_regtest{false};", added("src/consensus/params.h"))
        self.assertIn("bool p2mr_pq_regtest{false};", added("src/kernel/chainparams.h"))
        # Only the regtest constructor copies the option.
        plus, _, hunks = FILES["src/kernel/chainparams.cpp"]
        self.assertEqual([line.strip() for line in plus], ["consensus.bqr_p2mr_pq_regtest = opts.p2mr_pq_regtest;"])
        self.assertIn("Faster than normal for regtest", hunks[0])
        chainparams = added("src/chainparams.cpp")
        self.assertIn('if (chain != ChainType::REGTEST && args.IsArgSet("-p2mrpqregtest")) {', chainparams)
        self.assertIn("throw std::runtime_error(", chainparams)
        self.assertIn('args.GetBoolArg("-p2mrpqregtest")', chainparams)
        self.assertIn("default: 0; refused on any chain but regtest", added("src/chainparamsbase.cpp"))
        self.assertIn("ArgsManager::DEBUG_ONLY", added("src/chainparamsbase.cpp"))

    def test_every_use_of_the_flag_in_validation_is_guarded(self):
        lines = FILES["src/validation.cpp"][0]
        guard = "bqr_p2mr_pq_regtest && "
        uses = [i for i, line in enumerate(lines) if "SCRIPT_VERIFY_P2MR_PQ_REGTEST" in line]
        self.assertEqual(len(uses), 2)
        for index in uses:
            self.assertIn(guard, lines[index - 1])
            self.assertIn("ChainType::REGTEST", lines[index - 1])
        self.assertIn("AreInputsStandard(tx, m_view, p2mr_pq_regtest)", added("src/validation.cpp"))
        self.assertRegex(added("src/validation.cpp"),
                         r"p2mr_pq_regtest\{args\.m_chainparams\.GetConsensus\(\)\.bqr_p2mr_pq_regtest && "
                         r"args\.m_chainparams\.GetChainType\(\) == ChainType::REGTEST\}")

    def test_flag_is_new_and_never_standard_or_mandatory(self):
        self.assertIn("SCRIPT_VERIFY_P2MR_PQ_REGTEST = (1U << 21),", added("src/script/interpreter.h"))
        self.assertNotIn("SCRIPT_VERIFY_P2MR_PQ_REGTEST", added("src/policy/policy.h"))
        self.assertIn("p2mr_pq::IsP2MROutput(prev.scriptPubKey)", added("src/policy/policy.cpp"))
        self.assertIn("allow_p2mr_pq_regtest && whichType == TxoutType::WITNESS_UNKNOWN", added("src/policy/policy.cpp"))

    def test_interpreter_branch_is_native_witness_v2_behind_the_flag(self):
        self.assertIn("} else if (witversion == 2 && program.size() == p2mr_pq::PROGRAM_SIZE && !is_p2sh && "
                      "(flags & SCRIPT_VERIFY_P2MR_PQ_REGTEST)) {", added("src/script/interpreter.cpp"))

    def test_cpp_constants_match_the_specification_code(self):
        header = added("src/script/p2mr_pq.h")
        expected = {"LEAF_SINGLE": f"0x{rules.LEAF_SINGLE:02x}", "LEAF_CHUNKED": f"0x{rules.LEAF_CHUNKED:02x}",
                    "LEAF_SCRIPT_SIZE": str(rules.SCRIPT_SIZE), "CHUNK_SIZE": str(rules.CHUNK_SIZE),
                    "CONTROL_MAX_NODE_COUNT": str(rules.MAX_PATH), "ANNEX": f"0x{rules.ANNEX_TAG:02x}"}
        for name, value in expected.items():
            self.assertRegex(header, rf"static constexpr \w+ {name} = {value};")
        self.assertIn(f'SIGHASH_TAG[] = "{rules.SIGHASH_TAG.decode()}";', header)
        source = added("src/script/p2mr_pq.cpp")
        for suite, (_, size) in rules.SUITES.items():
            name = {1: "SUITE_SHA2_128S", 2: "SUITE_SHA2_128F"}[suite]
            self.assertIn(f"case {name}: return {size};", source)
        self.assertIn("case SUITE_SHA2_128S: params = &slh_dsa_sha2_128s; break;", source)
        self.assertIn("case SUITE_SHA2_128F: params = &slh_dsa_sha2_128f; break;", source)

    def test_rule_order_in_cpp_follows_the_specification(self):
        source = added("src/script/p2mr_pq.cpp")
        body = source[source.index("Result Evaluate("):source.index("bool VerifySLHDSA(")]
        positions = [body.index(f"Rule::{rule}") for rule in ("R3", "R4", "R5", "R6", "D", "R7", "R8", "R9",
                                                                "R10", "R11", "R12")]
        self.assertEqual(positions, sorted(positions))

    def test_script_error_strings_match_the_differential_harness(self):
        source = added("src/script/script_error.cpp")
        strings = re.findall(r'return "(P2MR-PQ [^"]+)";', source)
        self.assertEqual(sorted(s.replace(" ", "_") for s in strings), sorted(differential.RULE_ERRORS.values()))

    def test_script_error_fallthrough_keeps_unknown_error(self):
        # Post-image of the patched switch in ScriptErrorString(): the labels that fall
        # through to `break` (and so to "unknown error") must stay exactly the upstream ones.
        post = [line[1:].strip() for hunk in FILES["src/script/script_error.cpp"][2]
                for line in hunk.splitlines()[1:] if line[:1] in (" ", "+")]
        returned = {}
        for index, line in enumerate(post):
            label = re.match(r"case (SCRIPT_ERR_\w+):$", line)
            if label:
                target = next(t for t in post[index + 1:] if t.startswith(("return", "default:")))
                returned[label.group(1)] = target
        self.assertEqual(returned["SCRIPT_ERR_UNKNOWN_ERROR"], "default: break;")
        self.assertEqual(returned["SCRIPT_ERR_ERROR_COUNT"], "default: break;")
        new = {name: target for name, target in returned.items() if name.startswith("SCRIPT_ERR_P2MR_PQ_")}
        self.assertEqual(len(new), 11)
        self.assertTrue(all(target.startswith('return "P2MR-PQ ') for target in new.values()), new)
        self.assertEqual(len(set(new.values())), 11)
        self.assertIn("BOOST_AUTO_TEST_CASE(script_error_strings_keep_upstream_values)",
                      added("src/test/p2mr_pq_tests.cpp"))
        self.assertIn('BOOST_CHECK_EQUAL(ScriptErrorString(SCRIPT_ERR_UNKNOWN_ERROR), "unknown error");',
                      added("src/test/p2mr_pq_tests.cpp"))

    def test_unit_test_suite_is_registered(self):
        self.assertIn("p2mr_pq_tests.cpp", added("src/test/CMakeLists.txt"))
        self.assertIn("BOOST_AUTO_TEST_CASE(switch_is_regtest_only)", added("src/test/p2mr_pq_tests.cpp"))


class Pins(unittest.TestCase):
    def test_bitcoin_core_pin_matches_sources_s40(self):
        sources = (ROOT / "research/SOURCES.md").read_text(encoding="utf-8")
        s40 = next(line for line in sources.splitlines() if line.startswith("- **S40 "))
        self.assertIn(pins.BITCOIN_COMMIT, s40)
        self.assertIn(pins.BITCOIN_ARCHIVE["sha256"], s40)
        self.assertIn(f"{pins.BITCOIN_ARCHIVE['size']:,}", s40)
        self.assertEqual(pins.BITCOIN_ARCHIVE["url"],
                         f"https://codeload.github.com/bitcoin/bitcoin/tar.gz/{pins.BITCOIN_COMMIT}")

    def test_slhdsa_pin_is_shared_with_the_r04_baseline(self):
        url, _, digest = prepare.ARCHIVES["slhdsa-c.tar.gz"]
        self.assertEqual((pins.SLHDSA_ARCHIVE["url"], pins.SLHDSA_ARCHIVE["sha256"]), (url, digest))
        self.assertEqual(pins.SLHDSA_COMMIT, prepare.REFERENCE)
        sources = (ROOT / "research/SOURCES.md").read_text(encoding="utf-8")
        s16 = next(line for line in sources.splitlines() if line.startswith("| S16 |"))
        self.assertIn(pins.SLHDSA_ARCHIVE["sha256"], s16)

    def test_build_options_exclude_wallet_gui_and_network_extras(self):
        for option in ("-DENABLE_WALLET=OFF", "-DBUILD_GUI=OFF", "-DWITH_ZMQ=OFF"):
            self.assertIn(option, pins.CMAKE_OPTIONS)


class Isolation(unittest.TestCase):
    def command(self, p2mr=True, extra=()):
        datadir = Path(tempfile.gettempdir()) / "bqr-r10-test" / "data"
        return node.bitcoind_command("/x/bitcoind", datadir, 18555, 18556, p2mr, extra)

    def test_every_isolation_option_is_present(self):
        args = self.command()
        for option in ("-regtest", "-noconnect", "-listen=0", "-dnsseed=0", "-discover=0", "-fixedseeds=0",
                       "-port=18555", "-rpcport=18556", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
                       "-natpmp=0", "-p2mrpqregtest=1"):
            self.assertIn(option, args)
        self.assertTrue(any(a.startswith("-datadir=") for a in args))
        self.assertTrue(any(a.startswith("-conf=") and a.endswith("bitcoin.conf") for a in args))
        self.assertNotIn("-p2mrpqregtest=1", self.command(p2mr=False))
        self.assertFalse(any(a in args for a in ("-testnet", "-signet", "-testnet4", "-chain=main")))

    def test_data_directory_must_be_temporary(self):
        temp = Path(tempfile.gettempdir()).resolve()
        for outside in (temp.parent / "bqr-not-temporary", temp):  # independent of where the repo lives
            with self.assertRaises(ValueError):
                node.bitcoind_command("/x/bitcoind", outside, 1, 2, True)
        self.assertIn(f"-datadir={temp / 'bqr-r10-x' / 'data'}",
                      node.bitcoind_command("/x/bitcoind", temp / "bqr-r10-x" / "data", 1, 2, True))
        with self.assertRaises(ValueError):
            node.bitcoind_command("/x/bitcoind", Path.home() / ".bitcoin", 1, 2, True)

    def test_forbidden_extra_options_are_refused(self):
        for arg in ("-testnet", "-testnet4", "-signet", "-chain=main", "-chain=regtest", "-connect=1.2.3.4",
                    "-addnode=1.2.3.4", "-seednode=x", "-listen", "-listen=1", "-nolisten=0", "-dnsseed",
                    "-discover=1", "-rpcbind=0.0.0.0", "-rpcallowip=0.0.0.0/0", "-proxy=127.0.0.1:9050",
                    "-conf=/etc/bitcoin.conf", "-datadir=/root", "-rpcpassword=x", "-p2mrpqregtest=0",
                    "-nop2mrpqregtest", "-port=8333", "-onlynet=onion", "-networkactive=1", "-fixedseeds=1",
                    "noflag"):
            with self.subTest(arg=arg), self.assertRaises(ValueError):
                node.check_extra_args([arg])
        node.check_extra_args(["-debug=bench", "-txindex=1", "-par=1"])

    def test_strace_audit(self):
        root = Path(tempfile.gettempdir()) / "bqr-r10-audit"
        log = textwrap.dedent(f"""\
            10 openat(AT_FDCWD, "/lib/x86_64-linux-gnu/libc.so.6", O_RDONLY|O_CLOEXEC) = 3
            10 openat(AT_FDCWD, "{root}/data/regtest/debug.log", O_WRONLY|O_CREAT|O_APPEND, 0666) = 4
            10 openat(AT_FDCWD, "/home/user/.bitcoin/bitcoin.conf", O_RDONLY) = -1 ENOENT (No such file)
            11 openat(AT_FDCWD, "/var/tmp/evil", O_RDWR|O_CREAT, 0600) = 5
            11 readlink("/proc/self/exe", "/x/bitcoind", 4096) = 11
            11 mkdir("{root}/data/regtest/blocks", 0777) = 0
            11 rename("{root}/a", "/srv/b") = 0
            12 newfstatat(AT_FDCWD, "/opt/thing", {{st_mode=S_IFDIR|0755}}, 0) = 0
            12 bind(7, {{sa_family=AF_INET, sin_port=htons(18556), sin_addr=inet_addr("127.0.0.1")}}, 16) = 0
            12 connect(8, {{sa_family=AF_INET, sin_port=htons(8333), sin_addr=inet_addr("1.2.3.4")}}, 16) = 0
            12 connect(9, {{sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("8.8.8.8")}}, 16) = -1 ECONNREFUSED
            """)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "log"
            path.write_text(log)
            writes, reads, connects, binds = node.file_and_network_audit(path, root)
        self.assertEqual(writes, ["/srv/b", "/var/tmp/evil"])
        self.assertEqual(reads, ["/opt/thing", "/x/bitcoind"])
        self.assertEqual(connects, ["1.2.3.4"])
        self.assertEqual(binds, ["127.0.0.1"])

    def audit(self, log, root):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "log"
            path.write_text(textwrap.dedent(log))
            return node.file_and_network_audit(path, root)

    def test_strace_audit_ignores_the_entropy_stats_of_bitcoin_core(self):
        # RandAddStaticEnv() (src/randomenv.cpp, v29.0) stat()s "/", ".", "/tmp", "/home" and
        # "/proc" for entropy, wherever the binary and the data directory are. With the work
        # directory under /tmp nothing else explains "/home", so these metadata-only calls
        # must not count as reads outside the temporary directory.
        root = Path(tempfile.gettempdir()) / "bqr-r10-audit"
        writes, reads, connects, binds = self.audit(f"""\
            10 execve("/x/bitcoind", ["/x/bitcoind", "-regtest"], 0x7ffd /* 4 vars */) = 0
            10 newfstatat(AT_FDCWD, "{root}/data", {{st_mode=S_IFDIR|0755, st_size=4096, ...}}, 0) = 0
            10 newfstatat(AT_FDCWD, "/", {{st_mode=S_IFDIR|0755, st_size=4096, ...}}, 0) = 0
            10 newfstatat(AT_FDCWD, ".", {{st_mode=S_IFDIR|0700, st_size=4096, ...}}, 0) = 0
            10 newfstatat(AT_FDCWD, "/tmp", {{st_mode=S_IFDIR|S_ISVTX|0777, st_size=4096, ...}}, 0) = 0
            10 newfstatat(AT_FDCWD, "/home", {{st_mode=S_IFDIR|0755, st_size=4096, ...}}, 0) = 0
            10 statx(AT_FDCWD, "/proc", AT_STATX_SYNC_AS_STAT, STATX_BASIC_STATS, {{stx_mask=STATX_BASIC_STATS}}) = 0
            10 openat(AT_FDCWD, "/proc/cmdline", O_RDONLY) = 5
            10 openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 5
            """, root)
        self.assertEqual((writes, reads, connects, binds), ([], ["/x/bitcoind"], [], []))

    def test_strace_audit_still_reports_other_accesses_to_those_paths(self):
        # Only a successful stat of exactly those directories is exempt: opening or listing
        # them, a path below them, a near miss, or a write still counts.
        root = Path(tempfile.gettempdir()) / "bqr-r10-audit"
        writes, reads, _, _ = self.audit("""\
            11 openat(AT_FDCWD, "/home", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = 5
            11 newfstatat(AT_FDCWD, "/home/user/.bitcoin", {st_mode=S_IFDIR|0700, ...}, 0) = 0
            11 newfstatat(AT_FDCWD, "/tmpx", {st_mode=S_IFDIR|0755, ...}, 0) = 0
            11 access("/", R_OK) = 0
            11 mkdir("/tmp", 0777) = 0
            """, root)
        self.assertEqual(writes, ["/tmp"])
        self.assertEqual(reads, ["/", "/home", "/home/user/.bitcoin", "/tmpx"])


FAKE_BITCOIND = '#!/bin/sh\necho "fake-bitcoind ran with $# arguments" >&2\nexit 3\n'
FAKE_STRACE = ('#!/bin/sh\nwhile [ "$1" != "-o" ]; do shift; done\n'
               'echo "fake-strace wrapped the node" > "$2"\nshift 2\nexec "$@"\n')


@unittest.skipUnless(os.name == "posix", "launches a fake bitcoind through /bin/sh")
class NodePaths(unittest.TestCase):
    """Relative paths given to Node keep their meaning although bitcoind runs in its own
    temporary directory (Popen cwd)."""

    def setUp(self):
        self.previous = os.getcwd()
        self.directory = tempfile.TemporaryDirectory()
        os.chdir(self.directory.name)
        for name, text in (("fake_bitcoind", FAKE_BITCOIND), ("fake_strace", FAKE_STRACE)):
            Path(name).write_text(text)
            Path(name).chmod(0o755)

    def tearDown(self):
        os.chdir(self.previous)
        self.directory.cleanup()

    def start(self, **options):
        """Start a Node on the fake binary; return the exception it raised."""
        instance = None
        try:
            instance = node.Node("./fake_bitcoind", "relative", p2mr=False, **options)
            instance.start()
        except Exception as error:  # noqa: BLE001 (the type is what the test checks)
            return error
        finally:
            if instance is not None:
                instance.cleanup()
        self.fail("the fake bitcoind cannot answer RPC calls")

    def test_relative_binary_path(self):
        error = self.start()
        self.assertIsInstance(error, RuntimeError, repr(error))
        self.assertIn("fake-bitcoind ran with", str(error))

    def test_relative_strace_wrapper_and_log(self):
        error = self.start(strace="trace.log", strace_bin="./fake_strace")
        self.assertIsInstance(error, RuntimeError, repr(error))
        self.assertIn("fake-bitcoind ran with", str(error))
        self.assertEqual(Path("trace.log").read_text(), "fake-strace wrapped the node\n")

    @unittest.skipUnless(os.path.exists("/usr/bin/strace"), "strace is not installed")
    def test_strace_found_by_name_with_a_relative_log(self):
        error = self.start(strace="trace.log")  # default strace_bin: the bare name "strace"
        self.assertIsInstance(error, RuntimeError, repr(error))
        self.assertIn("fake-bitcoind ran with", str(error))
        trace = Path("trace.log").read_text()
        self.assertIn(f'execve("{Path("fake_bitcoind").resolve()}"', trace)


class Serialization(unittest.TestCase):
    GENESIS_COINBASE_SIG = bytes.fromhex(
        "04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e"
        "206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73")
    GENESIS_KEY_SCRIPT = bytes.fromhex(
        "4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec11"
        "2de5c384df7ba0b8d578a4c702b6bf11d5fac")

    def test_regtest_genesis_block_known_answer(self):
        coinbase = txutil.Tx(1, [txutil.TxIn(bytes(32), 0xffffffff, 0xffffffff, self.GENESIS_COINBASE_SIG)],
                             [txutil.TxOut(50 * 100_000_000, self.GENESIS_KEY_SCRIPT)])
        self.assertEqual(txutil.display(coinbase.txid()),
                         "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")
        block = txutil.Block(1, bytes(32), 1296688602, 0x207fffff, [coinbase], nonce=2)
        self.assertEqual(txutil.display(block.hash()),
                         "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206")
        self.assertLessEqual(int.from_bytes(block.hash(), "little"), txutil.target(0x207fffff))

    def test_bip34_height_push(self):
        for height, expected in ((1, "51"), (16, "60"), (17, "0111"), (127, "017f"), (128, "028000"),
                                 (255, "02ff00"), (256, "020001"), (65536, "03000001")):
            self.assertEqual(txutil.push_height(height).hex(), expected, height)

    def test_coinbase_commits_to_witnesses(self):
        spend = txutil.Tx(2, [txutil.TxIn(bytes(32), 0, witness=[b"\x51"])], [txutil.TxOut(1, b"\x51")])
        block = txutil.build_block("00" * 32, 200, 1_700_000_000, 0x207fffff, [spend])
        coinbase = block.txs[0]
        root = txutil.merkle_root([bytes(32), spend.wtxid()])
        self.assertEqual(coinbase.outputs[1].script_pubkey,
                         b"\x6a\x24\xaa\x21\xa9\xed" + txutil.sha256d(root + bytes(32)))
        self.assertEqual(coinbase.inputs[0].script_sig[:3], txutil.push_height(201))
        self.assertLessEqual(block.weight(), 4_000_000)
        self.assertEqual(block.serialize()[:80], block.header())

    def test_vector_witnesses_sighashes_and_weights(self):
        for case in DOC["valid"]:
            with self.subTest(case=case["id"]):
                witness, tx, index = vectors.materialize(DOC, case)
                items = rules.parse_witness(witness)
                self.assertEqual(len(witness), case["witness_bytes"])
                inputs = [txutil.TxIn(i.txid, i.vout, i.sequence) for i in tx.inputs]
                inputs[index].witness = items
                ours = txutil.Tx(tx.version, inputs, [txutil.TxOut(o.amount, o.script_pubkey) for o in tx.outputs],
                                 tx.locktime)
                leaf = rules.leaf_hash(case["leaf_version"], bytes.fromhex(case["script"]))
                spent = [(i.amount, i.script_pubkey) for i in tx.inputs]
                self.assertEqual(txutil.spend_digest(ours, index, spent, leaf).hex(), case["sighash"])
                self.assertEqual(ours.serialize(with_witness=False).hex(), differential.unsigned_tx_hex(tx))
                self.assertEqual(ours.weight(), 3 * len(ours.serialize(False)) + len(ours.serialize()))

    def test_p2mr_output_matches_vector_roots(self):
        for case in DOC["valid"]:
            control = bytes.fromhex(case["control_block"])
            path = [control[i:i + 32] for i in range(1, len(control), 32)]
            spk, _, control_out = txutil.p2mr_output(case["leaf_version"], bytes.fromhex(case["script"]), path)
            self.assertEqual(spk.hex(), "5220" + case["merkle_root"])
            self.assertEqual(control_out, control)


FAKE_DRIVER = """
import json, sys
mode, vectors = sys.argv[1], json.load(open(sys.argv[2]))
expected = {c["id"]: ("accept", None) for c in vectors["valid"]}
expected.update({c["id"]: (c["expect"], c["rule"]) for c in vectors["invalid"]})
errors = json.loads(sys.argv[3])
for line in sys.stdin:
    case = line.split(" ")[0]
    outcome, rule = expected[case]
    if mode == "accept-all":
        outcome, rule = "accept", None
    if mode == "one-wrong-rule" and case == "e1-extra-empty-item":
        rule = "R11"
    if outcome == "accept":
        node = "accept No_error accept No_error"
    elif rule in ("R1",):
        node = "n/a - n/a -"
    elif rule == "R2":
        node = "reject Invalid_Taproot_control_block_size reject Invalid_Taproot_control_block_size"
    else:
        node = f"reject {errors[rule]} reject {errors[rule]}"
    print(case, outcome, rule or "-", node)
"""


class DifferentialHarness(unittest.TestCase):
    def run_fake(self, mode):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "driver.py"
            script.write_text(FAKE_DRIVER)
            command = [sys.executable, str(script), mode, str(differential.VECTORS),
                       json.dumps(differential.RULE_ERRORS)]
            return differential.run(command, vectors.recorded_oracle(DOC), DOC)

    def test_all_69_cases_are_sent(self):
        rows = list(differential.cases(DOC))
        self.assertEqual(len(rows), 69)
        self.assertEqual(len({row[0] for row in rows}), 69)
        self.assertEqual(sum(row[1] == ("accept", None) for row in rows), 6)

    def test_a_faithful_driver_gives_zero_mismatches(self):
        report, mismatches, total = self.run_fake("faithful")
        self.assertEqual((mismatches, total), (0, 69))
        self.assertTrue(all(line.endswith(" ok") for line in report))

    def test_an_accept_everything_driver_is_caught(self):
        _, mismatches, _ = self.run_fake("accept-all")
        self.assertEqual(mismatches, 63)

    def test_one_wrong_rule_is_caught(self):
        report, mismatches, _ = self.run_fake("one-wrong-rule")
        self.assertEqual(mismatches, 1)
        self.assertTrue(any(line.startswith("e1-extra-empty-item:") and "MISMATCH" in line for line in report))

    def test_node_verdicts_must_follow_the_rule_result(self):
        base = {"id": "x", "outcome": "reject", "rule": "R6", "consensus": "reject",
                "consensus_error": differential.RULE_ERRORS["R6"], "policy": "reject",
                "policy_error": differential.RULE_ERRORS["R6"]}
        self.assertEqual(differential.compare(("reject", "R6"), ("reject", "R6"), base), [])
        self.assertTrue(differential.compare(("reject", "R6"), ("reject", "R6"), dict(base, consensus="accept")))
        self.assertTrue(differential.compare(("reject", "R6"), ("reject", "R6"),
                                             dict(base, policy_error=differential.RULE_ERRORS["R5"])))
        self.assertTrue(differential.compare(("reject", "R6"), ("reject", "R5"), base))
        accepted = dict(base, outcome="accept", rule=None, consensus_error="No_error", policy_error="No_error",
                        policy="accept", consensus="accept")
        self.assertEqual(differential.compare(("accept", None), ("accept", None), accepted), [])
        self.assertTrue(differential.compare(("accept", None), ("accept", None), dict(accepted, policy="reject")))

    def test_driver_output_parsing(self):
        parsed = differential.parse_driver_output("id reject R1 n/a - n/a -")
        self.assertEqual((parsed["outcome"], parsed["rule"], parsed["consensus"]), ("reject", "R1", "n/a"))
        with self.assertRaises(ValueError):
            differential.parse_driver_output("id reject R1")


class Evidence(unittest.TestCase):
    """The committed logs of the local runs agree with the code and the vectors."""

    def read(self, name):
        return (EVIDENCE / name).read_text(encoding="utf-8")

    def test_differential_log_covers_every_vector_with_zero_mismatches(self):
        text = self.read("r10-differential.txt")
        self.assertIn("P2MR-PQ differential: 69 cases (6 valid, 63 invalid), oracle: rules.py + slhdsa-c "
                      "(libslhdsa.so), 0 mismatches", text)
        ids = [c["id"] for c in DOC["valid"]] + [c["id"] for c in DOC["invalid"]]
        lines = [line for line in text.splitlines() if re.match(r"^[\w-]+: expected=", line)]
        self.assertEqual(sorted(line.split(":")[0] for line in lines), sorted(ids))
        self.assertTrue(all(line.endswith(" ok") for line in lines))

    def test_mutation_log_kills_every_listed_mutation(self):
        from regtest_p2mr_pq import mutations  # noqa: E402 (imports only the harness)
        text = self.read("r10-mutations.txt")
        total = len(mutations.MUTATIONS)
        self.assertIn(f"P2MR-PQ C++ mutations: {total}/{total} killed", text)
        self.assertIn("unmutated driver after restore: 0/69 cases differ", text)
        for name, *_ in mutations.MUTATIONS:
            self.assertRegex(text, rf"killed\s+{re.escape(name)}:")

    def test_functional_log_has_no_failure(self):
        text = self.read("r10-functional.txt")
        self.assertRegex(text, r"P2MR-PQ functional: \d+ checks, 0 failures")
        for name in ("valid mempool: E1-128s", "valid mempool: E1-128f", "valid mempool: E2-128s",
                     "valid mempool: E2-128f", "reorg: invalidateblock then reconsiderblock",
                     "isolation: network counters", "audit: paths written outside the temporary directory",
                     "unpatched upstream v29.0 bitcoind", "patched bitcoind without -p2mrpqregtest",
                     "resource: block one E1-128f input over 4,000,000 WU"):
            self.assertIn(f"[ok] {name}:", text)
        self.assertNotIn("[FAIL]", text)

    def test_build_log_records_the_pins_and_this_patch(self):
        text = self.read("r10-build.txt")
        self.assertIn(pins.BITCOIN_ARCHIVE["sha256"], text)
        self.assertIn(pins.SLHDSA_ARCHIVE["sha256"], text)
        self.assertIn(sha256(pins.PATCH.read_bytes()).hexdigest(), text)
        self.assertIn("git apply --check", text)

    def test_core_unit_test_log_passes(self):
        text = self.read("r10-core-unit-tests.txt")
        self.assertIn('Test suite "p2mr_pq_tests" has passed with:\n    6 test cases out of 6 passed', text)
        self.assertRegex(text, r"Test +#\d+: p2mr_pq_tests \.+ +Passed")
        self.assertRegex(text, r"\n100% tests passed, 0 tests failed out of \d+\n")
        self.assertNotRegex(text, r"\*\*\*(Failed|Not Run|Exception|Timeout)")


if __name__ == "__main__":
    unittest.main()
