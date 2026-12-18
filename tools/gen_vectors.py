#!/usr/bin/env python3
"""Regenerate BIP39 test vectors and the weak-phrase blocklist data.

Usage:
    python3 tools/gen_vectors.py path/to/vectors.json

The input is the official English vectors file from the BIP39 test suite.
The script writes:
    tests/bip39_vectors.h
    src/security/blocklist_data.h
"""

import hashlib
import json
from pathlib import Path
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip())
        return 2

    vectors = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["english"]

    with Path("tests/bip39_vectors.h").open("w", encoding="utf-8") as f:
        f.write("/* Generated from the official BIP39 English test vectors. */\n")
        f.write("#ifndef BIP39_VECTORS_H\n#define BIP39_VECTORS_H\n\n")
        f.write("typedef struct {\n")
        f.write("    const char *entropy_hex;\n")
        f.write("    const char *mnemonic;\n")
        f.write("} bip39_vector;\n\n")
        f.write("static const bip39_vector bip39_vectors[] = {\n")
        for entropy, mnemonic, *_ in vectors:
            f.write(f'    {{"{entropy}", "{mnemonic}"}},\n')
        f.write("};\n\n")
        f.write("#define BIP39_VECTOR_COUNT (sizeof(bip39_vectors)/sizeof(bip39_vectors[0]))\n\n")
        f.write("#endif\n")

    with Path("src/security/blocklist_data.h").open("w", encoding="utf-8") as f:
        f.write("/*\n")
        f.write(" * SHA-256 hashes of publicly known BIP39 test-vector mnemonics and entropies.\n")
        f.write(" * These must never be used for real funds.\n")
        f.write(" * Generated from the official BIP39 English test vectors.\n")
        f.write(" */\n")
        f.write("#ifndef BLOCKLIST_DATA_H\n#define BLOCKLIST_DATA_H\n\n")
        f.write("#include <stdint.h>\n\n")
        f.write("static const uint8_t blocklist_mnemonic_hashes[][32] = {\n")
        for _, mnemonic, *_ in vectors:
            digest = hashlib.sha256(mnemonic.encode("utf-8")).digest()
            f.write("    {" + ", ".join(f"0x{b:02x}" for b in digest) + "},\n")
        f.write("};\n\n")
        f.write("static const uint8_t blocklist_entropy_hashes[][32] = {\n")
        for entropy, _, *_ in vectors:
            digest = hashlib.sha256(bytes.fromhex(entropy)).digest()
            f.write("    {" + ", ".join(f"0x{b:02x}" for b in digest) + "},\n")
        f.write("};\n\n")
        f.write(
            "#define BLOCKLIST_MNEMONIC_COUNT "
            "(sizeof(blocklist_mnemonic_hashes)/sizeof(blocklist_mnemonic_hashes[0]))\n"
        )
        f.write(
            "#define BLOCKLIST_ENTROPY_COUNT "
            "(sizeof(blocklist_entropy_hashes)/sizeof(blocklist_entropy_hashes[0]))\n\n"
        )
        f.write("#endif\n")

    print(f"generated {len(vectors)} vectors")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
