# BIP39 Dice Seed Generator

A small, self-contained C application that turns five-dice rolls into a BIP39
English mnemonic. It is designed for offline use on a trusted Linux/POSIX
machine.

> **Warning:** This program handles secret material. Run it on a trusted,
> offline computer. Terminal scrollback, tmux/screen logs, shell redirection,
> and screen capture can expose a mnemonic printed to stdout. Dice values are
> secret too: a normal terminal echoes what you type, and that echo can be
> logged. Use a terminal with logging disabled.

## What it does

- Collects entropy from **five simultaneous six-sided dice**.
- Produces a **12-word** (128-bit) or **24-word** (256-bit) BIP39 mnemonic.
- Supports pausing and resuming a long dice session through a
  **password-encrypted progress file**.
- Can print the mnemonic to stdout, save it to a plaintext file, save the final
  entropy to a plaintext hex file, or save an **age- or gpg-encrypted backup**.
- Checks generated entropy against known weak/public test phrases.
- Keeps all entropy and mnemonic material in memory during normal operation.
- Does **not** implement a BIP39 passphrase or a wallet. The generated mnemonic
  can be imported into any BIP39-compatible wallet.

## Build

Requirements:

- Linux or another POSIX-like system
- C11 compiler (GCC or Clang)
- GNU Make

```sh
make
./bip39-dice
```

Useful non-interactive commands:

```sh
./bip39-dice --version   # version, build id, wordlist SHA-256
./bip39-dice --help      # usage summary
```

Install:

```sh
sudo make install
```

The default install prefix is `/usr/local`. Override it with
`make install PREFIX=/opt/bip39-dice`.

## Quick start

```text
$ ./bip39-dice

Main menu
  1) Generate a new mnemonic from dice entropy
  2) Resume from an encrypted progress file
  3) How the dice method works
  4) Quit
```

Choose option 1, then choose 12 or 24 words, then enter five dice values per
round:

```text
Round 1/16 > 3 1 5 6 2
Round 2/16 > 6 1 2 3 4
...
```

When collection is complete, the output menu appears:

```text
Output
  1) Write mnemonic to stdout
  2) Save mnemonic to a plaintext file
  3) Save entropy to a plaintext file
  4) Save encrypted backup (age or gpg)
  5) Quit
```

## Dice method

Each round is five dice. Five fair dice contain about `log2(6^5) = 12.925` bits
of raw entropy.

| Mnemonic |  Entropy | Rounds | Dice | Raw dice entropy |
| -------- | -------: | -----: | ---: | ---------------: |
| 12 words | 128 bits |     16 |   80 |       206.8 bits |
| 24 words | 256 bits |     32 |  160 |       413.6 bits |

The extra rounds give a safety margin for imperfect dice. The app also checks
the face distribution and warns about suspicious patterns.

Before rolling, give each die a fixed position (for example, left to right).
Enter the five values in that positional order every round. Do **not** sort the
values: order is part of the entropy. An ordered five-dice round has about 12.9
bits of raw entropy, while a sorted round has only about 8.0 bits. Spaces, tabs,
and commas are accepted. During collection:

- `p` pauses, saves encrypted progress, and exits.
- `q` quits without saving.
- `h` shows help.

The app does not use typing timing as entropy.

## Pausing and resuming

A long dice session can be paused before any round:

```text
Round 5/16 > p

Pause and save progress
Encryption password (required, min 12 characters):
Confirm password:
Progress file path: progress.bin
```

The app writes an authenticated, encrypted file with mode `0600` and exits. The
password is required. There is no unencrypted progress file.

To resume, choose option 2 from the main menu and enter the same path and
password:

```text
Progress file path: progress.bin
Progress file password:
Loaded 12-word progress: 4 of 16 rounds complete.
Delete the encrypted progress file now? [y/N]
```

The file contains the dice rounds collected so far, not the final mnemonic. If
you lose the password, the progress cannot be recovered. If you delete the file
after resuming, the app can continue in memory.

### Password guidance

- Use a long, unique passphrase. The app requires at least 12 characters.
- Passwords are used exactly as entered; no Unicode normalization is applied.
  Enter the same bytes when resuming.
- The progress-file password is **not** a BIP39 passphrase. It protects the
  partial dice transcript on disk and does not change the final mnemonic.
- The password is never stored in the file, in `argv`, or in the environment.
- File metadata such as the filename, size, and timestamps is not encrypted.

The progress file uses scrypt (`N=2^17`, `r=8`, `p=1`) and ChaCha20-Poly1305.
Loading a progress file with weaker KDF parameters than those production
defaults is refused; reduced parameters are used only by the test suite. See
[docs/PROGRESS_FILE.md](docs/PROGRESS_FILE.md) for the byte-level format.

## Output files

Options 2 and 3 write plaintext and ask for confirmation first.

- **Mnemonic file:** one line containing the mnemonic and a trailing newline.
- **Entropy file:** lowercase hex and a trailing newline. 32 hex characters for
  12 words, 64 for 24 words. The final entropy can regenerate the mnemonic.

Files are created with mode `0600` using `O_EXCL` and `O_NOFOLLOW`; existing
files and symlinks are refused. The app does not create temporary files for
these outputs. Paths are used literally; shell expansion such as `~` or
environment variables is not performed.

### Encrypted backup

Option 4 writes an encrypted backup containing the word count, mnemonic, and
entropy. The app uses **age** when it is installed; otherwise it uses **gpg**.
The selected tool prompts for its own passphrase. The app does not store the
passphrase, and the output file is created with mode `0600` using the same
secure file path semantics.

The file is a standard age or OpenPGP container, not a custom format. After
writing it, the app prints commands such as:

```sh
age -d 'backup.age'
age -d 'backup.age' | less
```

or, for gpg:

```sh
gpg --decrypt 'backup.gpg'
gpg --decrypt 'backup.gpg' | less
```

The `| less` form avoids the app writing a plaintext file, but the viewer and
terminal scrollback can still expose the mnemonic. Decrypt in a private terminal
with logging disabled.

If neither age nor gpg is installed, option 4 is unavailable; use stdout or a
plaintext file instead, or install one of those tools.

## Security properties

- Normal generation is memory-only: no logs, temp files, telemetry, or network.
  Only a one-way `Entropy SHA-256` fingerprint is printed to stderr; the
  transcript hash, which is the entropy extractor output, is never displayed.
- Core dumps are disabled where the platform supports it.
- Secret buffers are wiped with `explicit_bzero` or a non-optimizable fallback.
- Passwords are read from the controlling terminal with echo disabled.
- File writes use exclusive creation, regular-file checks, mode `0600`, and
  `fsync`.
- Encrypted backups use the standard age or OpenPGP container written by the
  selected external tool; the app does not invent a custom encrypted format.
- The build uses stack protection, `FORTIFY_SOURCE`, PIE, and RELRO where the
  toolchain supports them.
- The app refuses to print a known weak/public test phrase.

The progress file protects the partial dice transcript at rest, but it cannot
protect against a compromised host, a keylogger, a logged terminal, or an
attacker who can read memory. Dice input is also secret and can be captured by
terminal echo/logging. See [SECURITY.md](SECURITY.md) for the full threat model.

## Checksums and signed releases

Build checksums:

```sh
make checksums
make verify-checksums
```

Sign the checksum manifest with minisign:

```sh
make sign
MINISIGN_PUBKEY='...' make verify-signature
```

The private signing key is never stored in this repository. The public key
should be published with the release and pinned in your verification
instructions.

## Quality checks and tests

```sh
make test          # unit and integration tests
make test-pty      # optional real-terminal password test
make check         # formatting, lint (if installed), tests, checksums
make sanitize      # ASan + UBSan
make valgrind      # valgrind, if installed
make coverage      # gcov/lcov coverage build
make fuzz          # libFuzzer harness, if clang is installed
```

The test suite includes:

- SHA-256, scrypt (RFC 7914), and ChaCha20-Poly1305 (RFC 8439) vectors.
- All official BIP39 English vectors for 12- and 24-word mnemonics.
- Dice parsing, transcript derivation, quality checks, and weak-phrase blocking.
- Progress-file encryption, wrong-password rejection, tamper detection,
  truncation, parameter validation, and weak-KDF rejection.
- Encrypted-export tool detection, stdin/stdout piping, secure file creation,
  and failure handling.
- End-to-end app tests, including pause/resume equivalence, file output,
  encrypted export, and checks that stderr never contains the entropy or
  mnemonic.

See [TESTING.md](TESTING.md) for details and [DESIGN.md](DESIGN.md) for the
internal design.

## Limitations

- English BIP39 wordlist only.
- 12- and 24-word mnemonics only.
- No BIP39 passphrase, seed derivation, address derivation, or wallet.
- Linux/POSIX only.
- The progress file is only as strong as the password chosen for it.
- Encrypted backups require `age` or `gpg`; the app does not bundle either.
- An encrypted backup is only as strong as its passphrase; losing the passphrase
  loses the backup. A paper mnemonic backup is still advisable.
- Secure deletion is not guaranteed on SSDs, journaling filesystems, or
  copy-on-write filesystems.

## License

MIT. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The BIP39 English wordlist is
from the [bitcoin/bips](https://github.com/bitcoin/bips) repository and is
distributed under the MIT license.
