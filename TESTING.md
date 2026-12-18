# Testing

## Quick commands

```sh
make test          # unit and integration tests
make test-pty      # optional pty test for the real hidden password prompt
make validation    # optional live cross-check against external BIP39 oracles
make check         # format-check + lint (if installed) + tests + checksums
make sanitize      # ASan + UBSan build and test
make valgrind      # run the test binary under valgrind, if installed
make coverage      # gcov/lcov coverage build
make fuzz          # libFuzzer dice parser harness, if clang is installed
```

`make test` builds `build/run_tests` and runs every test group. The test
framework is a small set of C macros in `tests/test_util.h`; there is no
external test dependency.

## External BIP39 oracle cross-check

`make validation` is an optional, separate suite in `validation/`. It builds a
test-only `build/entropy_cli` helper (without changing `src/main.c`) and
compares the app's BIP39 code against both `python-mnemonic` and `@scure/bip39`.
It covers fixed official vectors and edge cases, invalid entropy and mnemonics,
and randomized entropy fuzzing. It is not part of `make test` or `make check`
because it requires the external Python and Node packages; see
`validation/README.md` for setup and options.

## Test groups

### SHA-256

- NIST vectors for the empty string, `abc`, and a multi-block message.
- Incremental updates.
- One million `a` characters.

### scrypt

- RFC 7914 vector `P=""`, `S=""`, `N=16`, `r=1`, `p=1`.
- RFC 7914 vector `P="password"`, `S="NaCl"`, `N=1024`, `r=8`, `p=16`.
- Invalid parameters: `N=1`, non-power-of-two `N`, zero `r`/`p`, zero output.

### ChaCha20-Poly1305

- RFC 8439 AEAD test vector.
- Successful decryption.
- Modified tag rejected.
- Modified ciphertext rejected.

### BIP39

- Every official English vector with 16 or 32 bytes of entropy.
- Generated mnemonic matches the vector.
- Generated mnemonic validates.
- Mutated mnemonic fails validation.
- Invalid entropy lengths and short output buffers are rejected.
- Wordlist length, first/last words, and pinned SHA-256.

### Dice and transcript

- Valid and invalid dice lines, separators, ranges, and counts.
- 16-round transcript hash and entropy against an externally computed value.
- Generated mnemonic for a fixed roll sequence.
- 32-round / 24-word finalization.
- Rejection of incomplete pools and mismatched word counts.

### Quality checks

- Balanced input passes.
- All-identical input fails.
- Missing face warns.
- Skewed face distribution fails.
- Repeated five-dice pattern warns.
- Consistently non-decreasing (sorted) rounds warn about lost positional
  entropy.

### Progress file

- Save/load round trip with reduced test KDF parameters.
- File mode `0600`.
- Wrong password returns an authentication error.
- Existing file is refused.
- Salt and nonce differ between saves.
- Raw dice rounds are not visible in the encrypted file.
- Tampered ciphertext, header, and tag are rejected.
- Truncated files and bad magic are rejected.
- Invalid KDF parameters are rejected before allocation/decryption.
- Production policy rejects the reduced test KDF parameters; the test-only
  `allow_weak_kdf` flag accepts them.
- Empty progress and empty-password cases.
- 12-word and app-level resume flows.

### Encrypted export

- Tool discovery prefers age and falls back to gpg.
- Relative `PATH` components are ignored.
- A tool receives the payload on stdin and its stdout becomes the file.
- Created file mode is `0600`.
- Existing output is refused.
- A failing tool, empty output, or missing tool leaves no output file.
- Null arguments fail closed.

### Secure file I/O

- Created file mode is `0600`.
- Existing file is refused.
- Symlink is refused for read and write.
- Directory is refused.
- FIFO is refused on read.
- Maximum-size limit is enforced.

### Blocklist

- Official test-vector entropy and mnemonic are blocked.
- Every supported official vector is blocked by both hashes.
- Degenerate entropy is blocked.
- Trivially low word diversity is blocked.
- A normal entropy/mnemonic pair is accepted.
- Invalid entropy length is blocked.
- Mnemonics longer than 24 words are rejected.

### End-to-end app

The app is driven through `app_run()` with an in-memory input script, a
temporary output stream, and a fake password callback. This keeps tests fast and
avoids embedding passwords in `argv` or the environment.

Scenarios:

- 12-word generation, print mnemonic, quit.
- 12-word generation, quit without printing; stderr stays free of secrets.
- 12-word generation, save mnemonic file.
- 12-word generation, save an encrypted backup through a fake age-compatible
  tool, and verify the decrypt/view hints.
- 24-word generation, save entropy file, print mnemonic, validate both.
- Pause after four rounds, save encrypted progress, exit.
- Resume, keep the progress file, finish, compare with uninterrupted run.
- Resume with a wrong password first, then the correct password, delete the
  progress file.
- Short password rejected, then valid password accepted.
- Invalid dice input is re-prompted.
- Quit without saving during collection.

Every generation scenario also checks that stderr does not contain the mnemonic,
the entropy, or the transcript hash.

## Manual pause/resume check

Because the real password prompt reads from `/dev/tty`, a normal shell pipe
cannot provide the password. Run the binary interactively:

```sh
./bip39-dice
```

Choose generation, enter a few rounds, type `p`, enter a password of at least 12
characters, and save to a temporary path. Start the app again, choose Resume,
enter the path and password, and finish. The mnemonic should match a run using
the same dice sequence without pausing.

## Manual encrypted-backup check

The automated suite uses fake tools, so it does not require a real age or gpg
installation. To check the real path, complete a generation, choose option 4,
and enter a temporary output path. The selected tool prompts for a passphrase.
Then run the printed command and verify that the output contains the word count,
mnemonic, and entropy:

```sh
age -d /tmp/backup.age
# or
gpg --decrypt /tmp/backup.gpg
```

Check that the output file was created with mode `0600` and that a second export
to the same path is refused. Cancelling the tool's passphrase prompt must not
leave an output file.

## Test vectors and generated files

- `tests/bip39_vectors.h` is generated from the official BIP39 English vectors.
- `src/security/blocklist_data.h` is generated from the same vectors.
- `src/bip39/wordlist.c` is generated from the official `english.txt`.
- `tools/gen_wordlist.py` and `tools/gen_vectors.py` document how to regenerate
  these files.

## Optional tools

The quality targets degrade gracefully when optional tools are missing:

- `clang-format`: `make format`, `make format-check`
- `clang-tidy` and `cppcheck`: `make lint`
- `scan-build`: `make analyze`
- `valgrind`: `make valgrind`
- `lcov`: `make coverage`
- `clang` with libFuzzer: `make fuzz`
- `minisign`: `make sign`, `make verify-signature`

The mandatory test suite only needs a C11 compiler and Make.
