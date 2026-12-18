# Design

## Goals

- Generate a BIP39 English mnemonic from five-dice entropy.
- Keep normal generation in memory only.
- Support pausing and resuming long sessions through an encrypted progress file.
- Make the core logic small, modular, and testable.
- Fail closed on weak or public test entropy.
- Produce a self-contained C11 binary with no runtime crypto dependencies.

## Application flow

```text
MAIN_MENU
  -> GENERATE
       -> WORD_COUNT
       -> DICE_COLLECT
            -> PAUSE_SAVE (encrypted, exits)
            -> QUIT_WITHOUT_SAVING
            -> COMPLETE
       -> QUALITY_CHECK
       -> BIP39
       -> BLOCKLIST
       -> RESULT_MENU
            -> STDOUT
            -> MNEMONIC_FILE
            -> ENTROPY_FILE
            -> ENCRYPTED_BACKUP
            -> QUIT
  -> RESUME
       -> PATH
       -> PASSWORD
       -> DECRYPT/VALIDATE
       -> CONTINUE DICE_COLLECT
       -> QUALITY_CHECK
       -> BIP39
       -> BLOCKLIST
       -> RESULT_MENU
  -> HELP
  -> QUIT
```

The app uses a small state machine in `src/app.c`. The UI prompts write to
stderr. The mnemonic is written to stdout only when the user chooses that
action.

## Dice entropy

Each round is five dice, each in `1..6`.

```text
round = [d1, d2, d3, d4, d5]
```

The transcript is:

```text
"BIP39-DICE"         10 bytes
version              1 byte   (1)
word_count           1 byte   (12 or 24)
total_rounds         2 bytes  (big-endian)
completed_rounds     2 bytes  (big-endian)
rounds               5 bytes per completed round
```

The final entropy is:

```text
entropy = SHA-256(transcript)[0:16]   // 12 words
entropy = SHA-256(transcript)[0:32]   // 24 words
```

Five fair dice have `log2(6^5) = 12.925` bits per round.

| Words | Rounds | Dice | Raw bits |
| ----- | -----: | ---: | -------: |
| 12    |     16 |   80 |    206.8 |
| 24    |     32 |  160 |    413.6 |

The extra rounds provide a margin for imperfect dice. The app also performs
simple quality checks:

- all six faces should appear;
- one face should not dominate;
- the same five-dice pattern should not dominate;
- all-identical input is rejected;
- every round being non-decreasing (a sign that the values were sorted) warns
  that the positional entropy was lost.

A warning asks for confirmation. A severe failure refuses the entropy.

## BIP39

For 16 or 32 bytes of entropy:

1. Compute `SHA-256(entropy)`.
2. Append the first `ENT/32` checksum bits.
3. Split the resulting bit string into 11-bit indices.
4. Look up each index in the official 2048-word English list.

The app validates the generated mnemonic before offering it for output. The
wordlist SHA-256 is pinned and tested.

## Weak-phrase blocklist

The blocklist contains SHA-256 hashes of:

- all official BIP39 English test-vector mnemonics;
- the corresponding test-vector entropies;
- trivially degenerate entropy (all bytes equal).

The app checks both the final entropy hash and the mnemonic hash, and rejects
mnemonics with trivially low word diversity. A match is refused with an
explanation. Tests call the BIP39 library directly, so the official vectors can
still be tested without bypassing the production check.

## Progress file

The progress file stores the raw dice rounds collected so far, plus metadata and
a partial transcript checksum. Raw rounds are small (at most 160 bytes), exact,
and allow the app to recompute the final transcript and quality checks.

The file is encrypted with a password using:

- scrypt `N=2^17`, `r=8`, `p=1`, 32-byte salt;
- ChaCha20-Poly1305 with a 12-byte nonce and 16-byte tag;
- the 64-byte header as AEAD associated data;
- a 32-byte SHA-256 of the partial transcript inside the ciphertext.

The byte layout is documented in [docs/PROGRESS_FILE.md](docs/PROGRESS_FILE.md).
The loader rejects files whose KDF parameters are outside the hard bounds, and
production builds also reject parameters weaker than the `N=2^17`, `r=8`, `p=1`
defaults. Tests opt in to reduced parameters through `allow_weak_kdf`.

## Encrypted backup

The result menu can write the mnemonic and entropy to a standard encrypted
container. The app prefers `age -p -a` and falls back to symmetric OpenPGP with
`gpg` (AES-256, SHA-512 S2K, high S2K count, armor, no agent cache).

The plaintext backup payload is a small text block containing the word count,
mnemonic, and entropy. It is written to the child process through a pipe and the
ciphertext is read back from another pipe. No plaintext temporary file is
created. The ciphertext is then written with `secure_write_file`. The app does
not implement its own encrypted format and does not handle the tool's
passphrase.

After a successful write, the app prints the exact decrypt command and a
`| less` variant. The path is shell-quoted for display only; the app never
invokes a shell.

## Module layout

```text
src/
  main.c                     process setup and entry point
  app.c / app.h              state machine and user flow
  ui.c / ui.h                menus, prompts, help, secret output
  entropy/
    dice.c / dice.h          dice pool and transcript
    quality.c / quality.h    distribution checks
  bip39/
    bip39.c / bip39.h        entropy -> mnemonic, validation
    wordlist.c / wordlist.h  official 2048-word list
  crypto/
    sha256.c / sha256.h
    scrypt.c / scrypt.h
    chacha20poly1305.c / .h
    random.c / random.h
    memzero.c / memzero.h
  io/
    input.c / input.h        bounded line input and dice parsing
    password.c / password.h  hidden terminal input
    secure_file.c / .h       O_EXCL/O_NOFOLLOW file I/O
    progress_file.c / .h     encrypted resume format
    encrypted_export.c / .h  age/gpg encrypted backup
    signals.c / .h           stop flag and signal handlers
  security/
    blocklist.c / .h
  util/
    hex.c / hex.h
```

The pure modules (`entropy`, `bip39`, `util`) do not print or touch the
filesystem. The crypto modules only read OS randomness and do not handle user
files. The app, I/O, and signal modules are thin wrappers around them.

## Security decisions

- No dynamic allocation for the mnemonic or password buffers.
- Password and key buffers are best-effort locked and wiped.
- The progress file is written only after an explicit pause command.
- Existing files and symlinks are refused.
- Output files are created with mode `0600` and `fsync`ed.
- The app never prints the mnemonic unless the user confirms.
- The transcript hash used as the entropy extractor output is never displayed.
- Encrypted backups use an external, standard age or OpenPGP container; the app
  pipes plaintext to the tool and does not create a plaintext temp file.
- The app never stores a BIP39 passphrase because it does not implement one.

## Testing strategy

- Known-answer tests for every cryptographic primitive.
- Official BIP39 vectors for 12- and 24-word mnemonics.
- Deterministic dice transcript tests with an externally computed expected hash
  and mnemonic.
- End-to-end app tests using an in-memory input stream and a fake password
  callback.
- Pause/resume equivalence tests: the final mnemonic must match an uninterrupted
  run.
- Encrypted-export tests with fake tools for success, cancellation, empty
  output, and secure file creation.
- Checks that stderr never contains the mnemonic, entropy, or transcript hash.
- Tamper, truncation, wrong-password, weak-KDF, and malformed-header tests.
- Sanitizer, valgrind, coverage, and fuzzing targets.
