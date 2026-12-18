#!/usr/bin/env python3
"""Live BIP39 cross-check against two independent implementations.

Compares the repository's BIP39 code (through build/entropy_cli) with:
  - Python: mnemonic (python-mnemonic)
  - JavaScript: @scure/bip39

Covers fixed edge cases, official vectors, invalid entropy, invalid mnemonics,
and dynamically generated entropy fuzzing.
"""

import argparse
import importlib.metadata
import json
from pathlib import Path
import random
import re
import secrets
import shutil
import subprocess
import sys

try:
    from mnemonic import Mnemonic
except ImportError:
    Mnemonic = None

SCRIPT_DIR = Path(__file__).resolve().parent
HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2})*$")
APP_SUPPORTED_LENGTHS = (16, 32)
BIP39_LENGTHS = (16, 20, 24, 28, 32)

OFFICIAL_FIXED = [
    (
        "00000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon about",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    ),
    (
        "80808080808080808080808080808080",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    ),
    (
        "ffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
    ),
    (
        "8080808080808080808080808080808080808080808080808080808080808080",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
    ),
    (
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
    ),
]

FIXED_INVALID_ENTROPY = [
    ("empty", ""),
    ("one-byte", "00"),
    ("15-bytes", "00" * 15),
    ("17-bytes", "00" * 17),
    ("31-bytes", "00" * 31),
    ("33-bytes", "00" * 33),
    ("64-bytes", "00" * 64),
    ("65-bytes", "00" * 65),
    ("odd-length-hex", "0" * 31),
    ("non-hex-prefix", "zz" + "00" * 15),
    ("non-hex-tail", "00" * 15 + "0g"),
    ("whitespace", "00 " * 16),
    ("0x-prefix", "0x" + "00" * 16),
]

FIXED_UNSUPPORTED_ENTROPY = [
    ("160-bit-valid-bip39", "00" * 20),
    ("192-bit-valid-bip39", "00" * 24),
    ("224-bit-valid-bip39", "00" * 28),
]


def edge_entropies():
    cases = []
    for length in (16, 32):
        prefix = f"edge-{length * 8}"
        patterns = [
            ("zeros", bytes(length)),
            ("ones", bytes([0xFF]) * length),
            ("0x7f", bytes([0x7F]) * length),
            ("0x80", bytes([0x80]) * length),
            ("0x55", bytes([0x55]) * length),
            ("0xaa", bytes([0xAA]) * length),
            ("ascending", bytes(range(length))),
            ("descending", bytes(range(255, 255 - length, -1))),
            ("first-bit", bytes([0x80]) + bytes(length - 1)),
            ("last-bit", bytes(length - 1) + bytes([0x01])),
            (
                "middle-bit",
                bytes(length // 2) + bytes([0x01]) + bytes(length - length // 2 - 1),
            ),
        ]
        for name, value in patterns:
            cases.append((f"{prefix}-{name}", value.hex()))
        cases.append((f"{prefix}-uppercase-hex", bytes(range(length)).hex().upper()))
    return cases


def build_valid_cases(rng, fuzz_cases):
    cases = []
    for index, (entropy_hex, mnemonic) in enumerate(OFFICIAL_FIXED):
        cases.append(
            {
                "label": f"official-{index}",
                "hex": entropy_hex,
                "known_mnemonic": mnemonic,
            }
        )
    for label, entropy_hex in edge_entropies():
        cases.append({"label": label, "hex": entropy_hex, "known_mnemonic": None})
    for index in range(fuzz_cases):
        for length in APP_SUPPORTED_LENGTHS:
            cases.append(
                {
                    "label": f"fuzz-{length * 8}-{index}",
                    "hex": rng.randbytes(length).hex(),
                    "known_mnemonic": None,
                }
            )
    return cases


def build_invalid_entropy_cases(rng, fuzz_cases):
    cases = [(label, entropy_hex, False) for label, entropy_hex in FIXED_INVALID_ENTROPY]
    for label, entropy_hex in FIXED_UNSUPPORTED_ENTROPY:
        cases.append((label, entropy_hex, True))

    for index in range(fuzz_cases // 2):
        if index % 2 == 0:
            length = rng.choice([n for n in range(0, 65) if n not in APP_SUPPORTED_LENGTHS])
            entropy_hex = rng.randbytes(length).hex()
            oracle_ok = length in BIP39_LENGTHS
            cases.append((f"fuzz-invalid-length-{length}-{index}", entropy_hex, oracle_ok))
        else:
            base = bytearray(rng.randbytes(rng.choice(APP_SUPPORTED_LENGTHS)))
            entropy_hex = base.hex()
            mode = index % 3
            if mode == 0:
                entropy_hex = entropy_hex[:-1]
            elif mode == 1:
                entropy_hex = entropy_hex[:5] + "g" + entropy_hex[6:]
            else:
                entropy_hex = "0x" + entropy_hex
            cases.append((f"fuzz-malformed-{index}", entropy_hex, False))
    return cases


def oracle_generate_python(hex_string):
    if not HEX_RE.fullmatch(hex_string):
        raise ValueError("invalid hex entropy")
    entropy = bytes.fromhex(hex_string)
    if len(entropy) not in BIP39_LENGTHS:
        raise ValueError("invalid entropy length")
    return Mnemonic("english").to_mnemonic(entropy)


def run_scure_oracle(payload):
    node = shutil.which("node")
    if node is None:
        raise RuntimeError("node was not found in PATH")
    helper = SCRIPT_DIR / "scure_oracle.mjs"
    proc = subprocess.run(
        [node, str(helper)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        raise RuntimeError(
            "failed to run @scure/bip39 oracle; run 'npm install' in validation/"
            + (f": {detail}" if detail else "")
        )
    return json.loads(proc.stdout)


def run_cli(cli, arguments):
    proc = subprocess.run(
        [str(cli), *arguments],
        text=True,
        capture_output=True,
        check=False,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def version_text():
    package_path = SCRIPT_DIR / "node_modules" / "@scure" / "bip39" / "package.json"
    if package_path.exists():
        scure_version = json.loads(package_path.read_text(encoding="utf-8"))["version"]
    else:
        scure_version = "2.5.0 (declared)"
    python_version = importlib.metadata.version("mnemonic")
    return python_version, scure_version


def make_invalid_mnemonics(base_mnemonics, wordlist):
    cases = []
    for index, mnemonic in enumerate(base_mnemonics):
        words = mnemonic.split()
        bad_checksum = None
        for word in wordlist:
            if word == words[-1]:
                continue
            candidate = " ".join(words[:-1] + [word])
            if not Mnemonic("english").check(candidate):
                bad_checksum = candidate
                break
        if bad_checksum is None:
            raise RuntimeError("could not construct an invalid checksum mnemonic")

        cases.extend(
            [
                (f"base-{index}-bad-checksum", bad_checksum),
                (f"base-{index}-unknown-word", "notaword " + " ".join(words[1:])),
                (f"base-{index}-too-few-words", " ".join(words[:-1])),
                (f"base-{index}-too-many-words", mnemonic + " abandon"),
                (f"base-{index}-single-word", words[0]),
            ]
        )
    cases.extend([("empty", ""), ("two-words", "abandon abandon")])
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__.strip())
    parser.add_argument(
        "--cli",
        default="build/entropy_cli",
        help="path to the test-only entropy_cli binary (default: build/entropy_cli)",
    )
    parser.add_argument(
        "--fuzz-cases",
        type=int,
        default=100,
        help="random entropies per supported length (default: 100)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="optional RNG seed for reproducible fuzzing",
    )
    args = parser.parse_args()

    if Mnemonic is None:
        print(
            "error: Python package 'mnemonic' is not installed.\n"
            "Install validation dependencies first (see validation/README.md).",
            file=sys.stderr,
        )
        return 2
    if args.fuzz_cases < 0:
        print("error: --fuzz-cases must be non-negative", file=sys.stderr)
        return 2

    cli = Path(args.cli)
    if not cli.is_file():
        print(
            f"error: {cli} was not found; build it first with 'make validation-cli'",
            file=sys.stderr,
        )
        return 2

    seed = args.seed if args.seed is not None else secrets.randbelow(2**63)
    rng = random.Random(seed)
    python_version, scure_version = version_text()
    print(f"oracles: python-mnemonic {python_version}, @scure/bip39 {scure_version}")
    print(f"fuzz seed: {seed}")

    valid_cases = build_valid_cases(rng, args.fuzz_cases)
    invalid_entropy = build_invalid_entropy_cases(rng, args.fuzz_cases)

    all_entropy_hex = [case["hex"] for case in valid_cases] + [
        entropy_hex for _, entropy_hex, _ in invalid_entropy
    ]
    scure = run_scure_oracle({"generate": all_entropy_hex, "validate": []})
    if len(scure["generate"]) != len(all_entropy_hex):
        print("error: unexpected response from @scure/bip39 oracle", file=sys.stderr)
        return 1

    valid_mnemonics = []
    for index, case in enumerate(valid_cases):
        label = case["label"]
        entropy_hex = case["hex"]
        py_mnemonic = oracle_generate_python(entropy_hex)
        scure_result = scure["generate"][index]
        if not scure_result["ok"]:
            print(f"FAIL {label}: scure oracle rejected valid entropy: {scure_result}")
            return 1
        js_mnemonic = scure_result["mnemonic"]
        if py_mnemonic != js_mnemonic:
            print(
                f"FAIL {label}: Python oracle and scure oracle disagree\n"
                f"  python: {py_mnemonic}\n  scure:  {js_mnemonic}"
            )
            return 1

        rc, c_mnemonic, err = run_cli(cli, ["generate", entropy_hex])
        if rc != 0:
            print(f"FAIL {label}: entropy_cli rejected valid entropy: {err}")
            return 1
        if c_mnemonic != py_mnemonic:
            print(
                f"FAIL {label}: entropy_cli disagrees with oracles\n"
                f"  entropy: {entropy_hex}\n  ours:    {c_mnemonic}\n  oracle:  {py_mnemonic}"
            )
            return 1
        known = case["known_mnemonic"]
        if known is not None and c_mnemonic != known:
            print(f"FAIL {label}: mnemonic does not match official vector")
            return 1
        valid_mnemonics.append((label, c_mnemonic))

    for offset, (label, entropy_hex, oracle_ok) in enumerate(invalid_entropy):
        index = len(valid_cases) + offset
        try:
            py_mnemonic = oracle_generate_python(entropy_hex)
            py_ok = True
        except Exception as exc:  # noqa: BLE001 - normalize oracle errors
            py_mnemonic = str(exc)
            py_ok = False

        scure_result = scure["generate"][index]
        if py_ok != scure_result["ok"] or py_ok != oracle_ok:
            print(
                f"FAIL {label}: oracles disagree with expected validity\n"
                f"  expected: {oracle_ok}\n  python:   {py_ok} ({py_mnemonic})\n"
                f"  scure:    {scure_result}"
            )
            return 1

        rc, c_mnemonic, _err = run_cli(cli, ["generate", entropy_hex])
        if rc == 0 or c_mnemonic:
            print(f"FAIL {label}: entropy_cli did not reject unsupported entropy")
            return 1

    base_mnemonics = []
    for label, mnemonic in valid_mnemonics:
        if label in ("official-0", "official-4", "edge-128-zeros", "edge-256-ones"):
            base_mnemonics.append(mnemonic)
    invalid_mnemonics = make_invalid_mnemonics(base_mnemonics, Mnemonic("english").wordlist)

    all_phrases = [mnemonic for _, mnemonic in valid_mnemonics] + [
        mnemonic for _, mnemonic in invalid_mnemonics
    ]
    scure_validation = run_scure_oracle({"generate": [], "validate": all_phrases})
    if len(scure_validation["validate"]) != len(all_phrases):
        print("error: unexpected response from @scure/bip39 oracle", file=sys.stderr)
        return 1

    for index, (label, mnemonic) in enumerate(valid_mnemonics):
        if not Mnemonic("english").check(mnemonic):
            print(f"FAIL {label}: Python oracle rejected a valid mnemonic")
            return 1
        scure_result = scure_validation["validate"][index]
        if not scure_result.get("ok") or not scure_result.get("valid"):
            print(f"FAIL {label}: scure oracle rejected a valid mnemonic: {scure_result}")
            return 1
        rc, _stdout, _err = run_cli(cli, ["validate", mnemonic])
        if rc != 0:
            print(f"FAIL {label}: entropy_cli rejected a valid mnemonic")
            return 1

    valid_count = len(valid_mnemonics)
    for offset, (label, mnemonic) in enumerate(invalid_mnemonics):
        index = valid_count + offset
        if Mnemonic("english").check(mnemonic):
            print(f"FAIL {label}: Python oracle accepted an invalid mnemonic")
            return 1
        scure_result = scure_validation["validate"][index]
        if not scure_result.get("ok") or scure_result.get("valid"):
            print(f"FAIL {label}: scure oracle accepted an invalid mnemonic: {scure_result}")
            return 1
        rc, _stdout, _err = run_cli(cli, ["validate", mnemonic])
        if rc == 0:
            print(f"FAIL {label}: entropy_cli accepted an invalid mnemonic")
            return 1

    print(f"valid entropy: {len(valid_cases)} cases matched both oracles")
    print(f"invalid entropy: {len(invalid_entropy)} cases rejected by entropy_cli")
    print(f"valid mnemonics: {len(valid_mnemonics)} cases accepted by all implementations")
    print(f"invalid mnemonics: {len(invalid_mnemonics)} cases rejected by all implementations")
    print("Cross-check passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
