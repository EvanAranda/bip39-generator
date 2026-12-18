# Security Notes

This document describes what the application protects, what it does not protect,
and the assumptions behind the design.

## Threat model

The intended environment is a trusted, offline Linux/POSIX machine with a
trusted operating system and terminal. The application is designed to reduce the
chance of accidental exposure of dice entropy and generated mnemonics.

It is **not** designed to defend against:

- a compromised operating system, firmware, compiler, or terminal;
- a hardware keylogger or screen recorder;
- an attacker who can read process memory or inspect the running process;
- physical observation of the dice or keyboard;
- biased, loaded, or non-random dice;
- a user who chooses a weak progress-file password;
- loss of the progress-file password;
- secure deletion on SSDs, journaling filesystems, or copy-on-write storage;
- metadata leakage from filenames, file sizes, or timestamps.

## What is protected

- Dice entropy and the mnemonic are kept in memory during normal generation.
  Only a one-way entropy fingerprint is written to stderr; the transcript hash
  is never displayed because it is the entropy extractor output.
- No logs, temporary files, telemetry, or network access are used.
- Core dumps are disabled with `setrlimit(RLIMIT_CORE, 0)`.
- On Linux, `prctl(PR_SET_DUMPABLE, 0)` is used.
- Secret buffers are wiped with `explicit_bzero` or a non-optimizable fallback.
- Password buffers are best-effort locked with `mlock`.
- Passwords are read from `/dev/tty` with terminal echo disabled.
- Output files are created with `O_EXCL`, `O_NOFOLLOW`, mode `0600`, and are
  checked to be regular files.
- The app refuses to overwrite existing output files or follow symlinks.
- The progress file is authenticated and encrypted; a wrong password or modified
  file is rejected.
- A progress file whose KDF parameters are weaker than the current production
  defaults is refused instead of silently accepted.
- Encrypted backups use a standard age or OpenPGP container; the app does not
  define a custom encrypted backup format. The plaintext backup payload is sent
  to the selected tool through a pipe, not through a temporary file.

## What is not protected

- **Terminal scrollback and logging:** printing the mnemonic to stdout can
  expose it to the terminal emulator, tmux/screen, shell redirection, or a
  screen recording. The app warns before writing to stdout. Dice input is also
  secret and is echoed by a normal terminal; use a terminal with logging off.
- **Plaintext output files:** actions 2 and 3 write plaintext by explicit user
  request. The app warns before writing.
- **Encrypted backup password:** the age/gpg passphrase protects the backup only
  as well as it is chosen. Losing it loses the backup; the app cannot recover
  it. Decrypting the backup writes plaintext to the terminal or a file, with the
  same terminal/logging risks.
- **External encryption tools:** age or gpg must be installed and trusted. The
  app relies on the tool's format, randomness, and passphrase handling. The tool
  receives the plaintext backup through a pipe and may keep it in its own memory
  or write its own temporary files; inspect the tool's behavior if that matters.
  Failure or cancellation of the tool aborts the export without leaving a
  partial ciphertext file.
- **Backup file contents:** the encrypted file contains the word count,
  mnemonic, and entropy. Anyone who decrypts it obtains both the mnemonic and
  the entropy.
- **Progress-file metadata:** the filename, size, and timestamps are visible.
  The number of completed rounds can be inferred from the file size.
- **Memory during operation:** `mlock` is best-effort and can fail. A privileged
  attacker or a compromised kernel may still read memory.
- **Swap:** `mlock` reduces but does not eliminate the possibility of sensitive
  data reaching swap or hibernation storage.
- **Secure deletion:** deleting a file does not guarantee that its contents are
  gone from an SSD, journal, snapshot, or backup.
- **Dice quality:** no software can turn biased dice into uniform randomness.
  The app warns about obviously skewed input, but the user is responsible for
  using fair dice.
- **Password strength:** the progress file is only as strong as the password.
  scrypt makes guessing expensive, but it cannot rescue a weak password.
- **BIP39 passphrase:** this app does not create or store a BIP39 passphrase. A
  mnemonic generated here can still be used with a passphrase in another wallet,
  but that passphrase is outside this app's scope.

## Entropy derivation

Each round is five dice values in `1..6`. The canonical transcript is:

```text
"BIP39-DICE" || version(1) || word_count(1)
             || total_rounds(2, big-endian)
             || completed_rounds(2, big-endian)
             || five dice bytes per completed round
```

The final entropy is the first 16 or 32 bytes of `SHA-256(transcript)`.

The app asks for 16 rounds for 12 words and 32 rounds for 24 words. Five dice
contain about 12.925 bits per round, so the raw input is about 206.8 bits and
413.6 bits respectively. This assumes the five dice are entered in a fixed,
value-independent positional order. Sorting the five values reduces a round to
252 possible multisets (about 8.0 bits), which removes the margin; the UI warns
when every round appears sorted.

## Weak entropy checks

The app rejects:

- entropy or mnemonics that match the official BIP39 test vectors;
- entropy whose bytes are all identical;
- mnemonics with trivially low word diversity;
- dice input that is all-identical or overwhelmingly skewed.

These checks are a safety net, not a substitute for fair dice.

## Progress-file cryptography

The progress file uses:

- **KDF:** scrypt, `N = 2^17`, `r = 8`, `p = 1`, 32-byte random salt.
- **AEAD:** ChaCha20-Poly1305, 12-byte random nonce, 16-byte tag.
- **Key:** 32 bytes derived from the password.
- **Randomness:** the OS CSPRNG (`getrandom`, with `/dev/urandom` fallback) is
  used only for the salt and nonce. It is not mixed into the mnemonic entropy.

The 64-byte header is authenticated as associated data. The ciphertext contains
the collected dice bytes and a SHA-256 checksum of the partial transcript. The
file format is documented in [docs/PROGRESS_FILE.md](docs/PROGRESS_FILE.md).

The password is required and must be at least 12 characters. It is never stored
in the file. Passwords are used as entered; no Unicode normalization is applied.
The app allows up to three password attempts on resume.

The loader enforces hard KDF bounds before allocating scrypt memory and, in
production builds, refuses parameters weaker than `log2(N)=17`, `r=8`, `p=1`.
Reduced parameters are accepted only by the test suite. This prevents an
attacker-supplied file from downgrading the work factor.

## Encrypted backup

The output menu can write the final mnemonic and entropy to a standard encrypted
container. The app does not implement a custom container:

- **age:** `age -p -a` (passphrase mode, ASCII armor).
- **gpg:** symmetric OpenPGP with AES-256, SHA-512 S2K, iterated-and-salted S2K
  mode, a high S2K count, ASCII armor, and `--no-symkey-cache`.

The app builds a small plaintext payload containing a format marker, version,
word count, mnemonic, and entropy; writes it to the tool's stdin through an
anonymous pipe; reads the ciphertext from the tool's stdout; and writes the
result with `secure_write_file` (`O_EXCL`, `O_NOFOLLOW`, mode `0600`). No
plaintext temporary file is created by the app.

The selected tool prompts for its own passphrase. The app never sees or stores
that passphrase. If the tool fails, is cancelled, exits unsuccessfully, or emits
no output, the export fails and no output file is created. If neither age nor
gpg is found in an absolute `PATH` component, the option is unavailable.

The app prints the exact decrypt command and a `| less` variant after a
successful write. Both expose the plaintext to the terminal and viewer;
decryption should be done on a trusted machine with logging disabled.

## Checksums and signing

- Only a one-way `Entropy SHA-256` fingerprint of the final entropy is displayed
  after collection. The transcript hash is the entropy extractor output and is
  never displayed.
- The BIP39 checksum is verified before output.
- The official wordlist SHA-256 is pinned and tested.
- `make checksums` creates `SHA256SUMS` for the binary and wordlist.
- `make sign` signs `SHA256SUMS` with minisign.
- Release signatures should be verified against a pinned public key published
  separately from the binary.

## Reporting a vulnerability

Do not include real mnemonics, entropy, or progress-file passwords in a report.
Provide a minimal reproduction with test vectors or synthetic data. If the issue
involves the release signing key, contact the maintainer through the published
security channel.
