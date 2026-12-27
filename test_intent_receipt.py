import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import intent_receipt as ir

ROOT = Path(__file__).resolve().parent
INTENT = (ROOT / "examples" / "intent.md").read_bytes()
TESTS = (ROOT / "examples" / "tests.json").read_bytes()
GOOD = "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3"
CASE = {"name": "a", "stdin_hex": "", "stdout": "0", "exit": 0}


def run(intent=INTENT, tests=TESTS, hex_text=GOOD):
    return ir.evaluate(intent, tests, hex_text)


def suite(**overrides):
    return json.dumps({"cases": [{**CASE, **overrides}]}).encode()


class Base(unittest.TestCase):
    def assertRefused(self, report, code):
        self.assertFalse(report["ok"])
        self.assertEqual(report["code"], code)
        self.assertIsNone(report["receipt"])


class CheckTests(Base):
    def test_good(self):
        report = run()
        self.assertTrue(report["ok"], report)
        self.assertEqual((report["code"], report["byte_count"]), ("OK", 25))
        self.assertRegex(report["receipt"], r"^[0-9a-f]{64}$")

    def test_bad_hex(self):
        for text in ("", "  ", "zz c3", "c", "3 1 c3", "0x31 c3"):
            with self.subTest(text=text):
                self.assertRefused(run(hex_text=text), "REFUSED_HEX")

    def test_size_limit(self):
        self.assertTrue(run(hex_text="90" * (ir.MAX_BYTES - 1) + "c3")["ok"])
        self.assertRefused(run(hex_text="90" * ir.MAX_BYTES + "c3"), "REFUSED_SIZE")

    def test_no_ret(self):
        self.assertRefused(run(hex_text="c3 90"), "REFUSED_RET")

    def test_syscall(self):
        self.assertRefused(run(hex_text="0f 05 c3"), "REFUSED_SYSCALL")

    def test_indirect_jump(self):
        for low in range(0xE0, 0xE8):
            with self.subTest(low=low):
                self.assertRefused(run(hex_text=f"ff {low:02x} c3"), "REFUSED_INDIRECT_JUMP")

    def test_infinite_loop(self):
        self.assertRefused(run(hex_text="eb fe c3"), "REFUSED_INFINITE_LOOP")

    def test_input_write(self):
        self.assertRefused(run(hex_text="c6 07 00 c3"), "REFUSED_INPUT_WRITE")

    def test_empty_intent(self):
        self.assertRefused(run(intent=b" \n\t"), "REFUSED_INTENT")

    def test_bad_tests_schema(self):
        bad = [
            b"not json", b"[]", b"{}", b'{"cases": []}', b'{"cases": [1]}',
            b'{"cases": [{"name": "a"}]}', b'{"cases": [], "cases": [1]}',
            b"[" * 100000, suite(name=""), suite(stdin_hex="zz"), suite(stdout=0),
            suite(exit=True), suite(exit=256), suite(exit=1.5), suite(extra=float("nan")),
            suite(extra=2**53), suite(extra="\ud800"),
        ]
        for raw in bad:
            with self.subTest(raw=raw[:60]):
                self.assertRefused(run(tests=raw), "REFUSED_TESTS")


class ReceiptTests(Base):
    def test_stable_across_formatting(self):
        compact = json.dumps(json.loads(TESTS), sort_keys=True).encode()
        first = run()["receipt"]
        self.assertEqual(first, run()["receipt"])
        self.assertEqual(first, run(tests=compact, hex_text=GOOD.replace(" ", "\n"))["receipt"])

    def test_changes_with_each_input(self):
        base = run()["receipt"]
        self.assertNotEqual(base, run(intent=INTENT + b"!")["receipt"])
        self.assertNotEqual(base, run(tests=TESTS.replace(b"294", b"295"))["receipt"])
        self.assertNotEqual(base, run(hex_text="90 " + GOOD)["receipt"])

    def test_separator_collision_refused(self):
        # Without the intent rule, both of these would hash the same byte stream.
        first, _ = ir.canonical_tests(suite())
        second, _ = ir.canonical_tests(suite(name="b"))
        program = b"\x90\n---\n" + second + b"\n---\n\xc3"
        self.assertTrue(run(intent=b"x", tests=first, hex_text=program.hex())["ok"])
        shifted = b"x\n---\n" + first + b"\n---\n\x90"
        self.assertRefused(run(intent=shifted, tests=second, hex_text="c3"), "REFUSED_INTENT")

    def test_markdown_rule_allowed(self):
        self.assertTrue(run(intent=b"a\n\n---\n\nb\n")["ok"])


class CliTests(unittest.TestCase):
    def cli(self, *args):
        base = [sys.executable, str(ROOT / "intent_receipt.py"),
                "--intent", str(ROOT / "examples" / "intent.md"),
                "--tests", str(ROOT / "examples" / "tests.json")]
        return subprocess.run(base + list(args), capture_output=True, text=True)

    def test_exit_codes(self):
        good = self.cli("--hex", GOOD)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(json.loads(good.stdout)["receipt"], run()["receipt"])
        self.assertEqual(self.cli("--hex", "0f 05 c3").returncode, 1)
        self.assertEqual(self.cli().returncode, 2)
        self.assertEqual(self.cli("--hex-file", "/no/such/file").returncode, 2)
        self.assertEqual(self.cli("--hex", "c3", "--hex-file", "x").returncode, 2)

    def test_hex_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "p.hex"
            path.write_text(GOOD + "\n")
            self.assertEqual(self.cli("--hex-file", str(path)).returncode, 0)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class BrowserParityTests(unittest.TestCase):
    def test_js_core_matches_python(self):
        html = (ROOT / "index.html").read_text()
        core = html.split("// --- core")[1].split("// --- end core ---")[0]
        inputs = [(INTENT.decode(), TESTS.decode(), h) for h in
                  (GOOD, "0f 05 c3", "ff e4 c3", "eb fe", "c6 07 c3", "", "zz")]
        inputs += [("x", t.decode(), "c3") for t in (
            suite(exit=1.0), suite(exit=1.5), suite(extra=2**53), suite(extra="\ud800"),
            suite(**{"\U0001F600": 1, "\uffff": [None, True, "\u2028\x7f\x01é"]}))]
        inputs += [("x", '{"cases": [], "c\\u0061ses": []}', "c3"), (" \n", "{}", "c3")]
        script = ("// " + core + "\nconst inputs = JSON.parse(require('fs').readFileSync(0));"
                  "Promise.all(inputs.map(i => evaluate(...i)))"
                  ".then(r => console.log(JSON.stringify(r)));")
        out = subprocess.run(["node", "-e", script], input=json.dumps(inputs),
                             capture_output=True, text=True, check=True).stdout
        for args, js in zip(inputs, json.loads(out), strict=True):
            py = ir.evaluate(args[0].encode(), args[1].encode(), args[2])
            with self.subTest(tests=args[1][:80], hex=args[2]):
                for key in ("ok", "code", "byte_count", "receipt"):
                    self.assertEqual(js[key], py[key], key)


if __name__ == "__main__":
    unittest.main()
