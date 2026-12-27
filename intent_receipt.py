#!/usr/bin/env python3
"""Fail-closed pre-check for agent-written machine code. Never executes the bytes."""
import argparse
import hashlib
import json
import re
import sys

MAX_BYTES = 1048576
MAX_DEPTH = 32  # nesting limit for the tests JSON
MAX_INT = 2**53 - 1  # larger integers would not survive the browser version
SPACE = " \t\r\n\f\v"
FORBIDDEN = [  # check name, byte regex, description
    ("syscall", rb"\x0f\x05", "raw syscall 0f 05"),
    ("indirect_jump", rb"\xff[\xe0-\xe7]", "indirect jump ff e0..e7"),
    ("infinite_loop", rb"\xeb\xfe", "self-loop eb fe"),
    ("input_write", rb"\xc6\x07", "write to input c6 07"),
]


def parse_hex(text):
    """Whitespace-separated groups of whole bytes. Raises ValueError."""
    groups = [g for g in re.split(f"[{SPACE}]+", text) if g]
    if not all(re.fullmatch(r"(?:[0-9a-fA-F]{2})+", g) for g in groups):
        raise ValueError("expected pairs of hex digits")
    return bytes.fromhex("".join(groups))


def _unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate object key")
    return obj


def _normalize(value, depth=0):
    """Allow only values that serialize identically here and in index.html."""
    if depth > MAX_DEPTH:
        raise ValueError("nested too deeply")
    if isinstance(value, dict):
        return {k: _normalize(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize(v, depth + 1) for v in value]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if not (-MAX_INT <= value <= MAX_INT) or value != int(value):
            raise ValueError("numbers must be integers within +/-(2^53-1)")
        return int(value)
    return value


def canonical_tests(raw):
    """Validate the tests JSON bytes and return their canonical form."""
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
    data = _normalize(data)
    cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(cases, list) or not cases:
        raise ValueError("need a non-empty 'cases' list")
    for i, case in enumerate(cases):
        if not isinstance(case, dict):
            raise ValueError(f"case {i}: not an object")
        for key in ("name", "stdin_hex", "stdout"):
            if not isinstance(case.get(key), str):
                raise ValueError(f"case {i}: '{key}' must be a string")
        if not case["name"]:
            raise ValueError(f"case {i}: 'name' is empty")
        parse_hex(case["stdin_hex"])
        code = case.get("exit")
        if type(code) is not int or not 0 <= code <= 255:
            raise ValueError(f"case {i}: 'exit' must be an integer 0..255")
    text = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8"), len(cases)


def evaluate(intent, tests, hex_text):
    """intent and tests are raw bytes, hex_text is str. Returns the report dict."""
    checks = []

    def add(name, ok, detail):
        checks.append({"name": name, "ok": ok, "detail": detail})

    try:
        program = parse_hex(hex_text)
        add("hex", bool(program), f"{len(program)} bytes" if program else "no bytes")
    except ValueError as exc:
        program = b""
        add("hex", False, str(exc))

    if program:
        add("size", len(program) <= MAX_BYTES, f"{len(program)} of {MAX_BYTES} max")
        add("ret", program[-1] == 0xC3, f"last byte is {program[-1]:02x}, need c3")
        for name, pattern, label in FORBIDDEN:
            hit = re.search(pattern, program)
            add(name, not hit, f"{label} at offset {hit.start()}" if hit else f"no {label}")
    else:
        for name in ["size", "ret"] + [f[0] for f in FORBIDDEN]:
            add(name, False, "not checked: no program bytes")

    try:
        text = intent.decode("utf-8")
        if not text.strip(SPACE):
            add("intent", False, "intent is empty")
        elif "\n---\n{" in text:
            # Would let two different inputs hash to the same receipt.
            add("intent", False, "intent contains the receipt separator followed by '{'")
        else:
            add("intent", True, f"{len(intent)} bytes")
    except UnicodeDecodeError:
        add("intent", False, "intent is not valid UTF-8")

    canonical = b""
    try:
        canonical, count = canonical_tests(tests)
        add("tests", True, f"{count} cases")
    except (ValueError, RecursionError) as exc:
        add("tests", False, str(exc))

    failed = [c["name"] for c in checks if not c["ok"]]
    receipt = None  # a refused input never gets a receipt
    if not failed:
        receipt = hashlib.sha256(b"\n---\n".join([intent, canonical, program])).hexdigest()
    return {
        "ok": not failed,
        "code": "REFUSED_" + failed[0].upper() if failed else "OK",
        "byte_count": len(program),
        "receipt": receipt,
        "checks": checks,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog="intent_receipt.py", description=__doc__)
    parser.add_argument("--intent", required=True, help="intent text file")
    parser.add_argument("--tests", required=True, help="test cases JSON file")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--hex", help='program bytes, e.g. "31 c0 c3"')
    source.add_argument("--hex-file", help="file containing hex text")
    args = parser.parse_args(argv)  # exits 2 on usage errors

    def read(path):
        try:
            with open(path, "rb") as handle:
                return handle.read()
        except OSError as exc:
            parser.error(f"cannot read {path}: {exc.strerror}")

    hex_text = args.hex
    if args.hex_file is not None:
        hex_text = read(args.hex_file).decode("ascii", errors="replace")
    report = evaluate(read(args.intent), read(args.tests), hex_text)
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
