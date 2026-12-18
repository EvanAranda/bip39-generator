# Live BIP39 oracle validation

This directory contains an optional test suite that cross-checks the app's BIP39
code against two independent implementations:

- Python: [`python-mnemonic`](https://github.com/trezor/python-mnemonic)
- JavaScript: [`@scure/bip39`](https://github.com/paulmillr/scure-bip39)

It is separate from `make test` and requires the external packages below.

## Setup

```sh
cd validation
uv venv .venv
uv pip install -r requirements.txt
npm install
cd ..
```

Python 3 and Node.js must be installed. `pip` can be used instead of `uv` if
preferred.

## Run

```sh
make validation
```

This builds the test-only `build/entropy_cli` helper and runs
`validation/crosscheck.py`. Options can be passed through:

```sh
make validation VALIDATION_ARGS="--fuzz-cases 500 --seed 12345"
```

Or invoke the script directly:

```sh
validation/.venv/bin/python validation/crosscheck.py \
    --cli build/entropy_cli --fuzz-cases 100
```

By default it generates 100 random entropies per supported size (200 total) plus
fixed edge cases, official vectors, invalid entropy inputs, and invalid mnemonic
validation cases. The fuzz seed is printed so failures can be reproduced with
`--seed`.

## What is tested

- Valid 128-bit and 256-bit entropy conversions match both oracles, including
  official vectors, all-zero/all-one patterns, single-bit placements, ascending
  and descending bytes, uppercase hex, and random fuzz entropy.
- Invalid entropy is rejected by `entropy_cli`: wrong lengths, malformed hex,
  odd-length hex, and other unsupported forms. Valid BIP39 sizes outside this
  app's 12/24-word scope (160/192/224-bit) are also confirmed rejected by the
  app while still accepted by the oracles.
- Valid mnemonics from every case are accepted by all three implementations.
- Invalid mnemonics (bad checksum, unknown word, wrong word count, empty) are
  rejected by all three implementations.
- Randomized fuzzing also includes random invalid lengths and malformed hex.

## Test-only helper

`entropy_cli.c` is a separate entrypoint. It links the existing app objects
without modifying `src/main.c` or the normal interactive binary. It is built as
`build/entropy_cli` and is not installed.

```sh
build/entropy_cli generate 00000000000000000000000000000000
build/entropy_cli validate "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
```

Use only public test vectors or freshly generated test entropy with this helper;
arguments are visible in the process list.
