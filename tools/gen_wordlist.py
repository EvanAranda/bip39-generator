#!/usr/bin/env python3
"""Regenerate src/bip39/wordlist.c from the official BIP39 English wordlist.

Usage:
    python3 tools/gen_wordlist.py path/to/english.txt

The source file is expected to contain exactly 2048 lowercase ASCII words,
one per line, sorted in BIP39 order.
"""

import hashlib
from pathlib import Path
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip())
        return 2

    source = Path(sys.argv[1])
    raw = source.read_bytes()
    words = raw.decode("ascii").split()

    if len(words) != 2048:
        raise SystemExit(f"expected 2048 words, found {len(words)}")
    if words != sorted(words):
        raise SystemExit("wordlist is not sorted")
    if len(set(words)) != 2048:
        raise SystemExit("wordlist contains duplicates")
    if not all(w.isascii() and w.islower() and w.isalpha() for w in words):
        raise SystemExit("wordlist contains an unexpected word")

    digest = hashlib.sha256(raw).hexdigest()
    out = Path("src/bip39/wordlist.c")
    with out.open("w", encoding="ascii") as f:
        f.write("/*\n")
        f.write(" * BIP39 English wordlist (2048 words).\n")
        f.write(" * Source: https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt\n")
        f.write(" * The BIP39 wordlist is distributed under the MIT license.\n")
        f.write(f" * SHA-256 of the source file: {digest}\n")
        f.write(" */\n\n")
        f.write('#include "bip39/wordlist.h"\n\n')
        f.write("const char *const bip39_wordlist[BIP39_WORDLIST_SIZE] = {\n")
        for word in words:
            f.write(f'    "{word}",\n')
        f.write("};\n\n")
        f.write(f'const char bip39_wordlist_sha256_hex[65] = "{digest}";\n')

    print(f"wrote {out} ({digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
