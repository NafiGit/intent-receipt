# intent-receipt

## The problem

An agent hands you machine code and says it does what you asked. Before a
reviewer or a real verifier spends time on it, two things are worth knowing:

1. Exactly which intent, test cases and bytes were submitted together. If any of
   them is swapped later, the earlier approval should not carry over.
2. Whether the bytes contain patterns you never want to run, such as a raw syscall.

`intent-receipt` answers both. It refuses on any doubt, and only input that
passes every check gets a SHA-256 receipt. It never executes the bytes.

## Usage

Python 3, standard library only.

```sh
python3 intent_receipt.py --intent examples/intent.md --tests examples/tests.json \
  --hex "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3"

python3 intent_receipt.py --intent examples/intent.md --tests examples/tests.json \
  --hex-file program.hex   # a text file of hex, not a raw binary
```

Output is JSON: `{ok, code, byte_count, receipt, checks:[{name, ok, detail}]}`.
`code` is `OK` or `REFUSED_<FIRST FAILED CHECK>`; `receipt` is `null` when refused.

| Exit | Meaning |
|------|---------|
| 0 | passed the pre-check |
| 1 | refused |
| 2 | usage error, including an unreadable file |

The files in `examples/` and the page presets are demo data (a byte-sum routine).

Run the tests with `python3 -m unittest -v`. The browser parity test needs Node
and is skipped without it.

## Browser version

Open `index.html`. It is one file with no external requests and runs the same
checks. Its receipt matches the CLI when the intent text is identical byte for
byte. Text areas use LF line endings, so an intent file with CRLF endings or a
BOM will give a different receipt in the CLI.

## Checks

| Check | Passes when |
|-------|-------------|
| `hex` | non-empty, whitespace-separated groups of whole bytes (no `0x` prefix) |
| `size` | at most 1048576 bytes |
| `ret` | last byte is `c3` |
| `syscall` | no `0f 05` |
| `indirect_jump` | no `ff e0` through `ff e7` |
| `infinite_loop` | no `eb fe` |
| `input_write` | no `c6 07` |
| `intent` | UTF-8, not blank, no `---` line directly followed by a line starting `{` |
| `tests` | object with a non-empty `cases` list; each case has `name` (non-empty string), `stdin_hex` (hex, may be empty), `stdout` (string), `exit` (0 to 255). No duplicate keys, only integers within ±(2^53−1), nesting at most 32 |

## Receipt

```
sha256( intent bytes + "\n---\n" + canonical tests JSON + "\n---\n" + program bytes )
```

Canonical JSON has sorted keys, no extra whitespace and unescaped UTF-8, so
reformatting the tests file does not change the receipt. The `intent` rule about
`---` stops an intent from imitating the separator, which would let two different
submissions share a receipt.

## Limits

- This is a pre-check, not a verifier. It does not run the code, so the test cases
  are validated for shape and hashed, never executed.
- Passing does not mean the code is safe or correct.
- Patterns are matched on raw bytes without disassembly. A match inside an
  immediate or displacement is refused too (false positive).
- The list is short and easy to get around. It does not catch `int 0x80`
  (`cd 80`), `sysenter` (`0f 34`), memory-operand indirect jumps (such as `ff 20`),
  indirect calls, other loop encodings or other ways of writing to the input.
- A final `c3` byte may be the tail of another instruction, not a real `ret`.
- A receipt is a fingerprint, not a signature. Anyone can compute one, so compare
  it against a value you recorded somewhere trusted.

## Screenshots

Both show the demo data.

![Browser page showing the good leaf demo data passing, with all checks and a receipt](docs/screenshot-good.png)

![Browser page showing the raw syscall demo data refused at the syscall check](docs/screenshot-refused.png)
