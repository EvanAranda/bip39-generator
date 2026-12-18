# AGENTS.md

C11/POSIX CLI that turns five-dice rolls into 12- or 24-word BIP39 English
mnemonics. Security-sensitive: read `README.md`, `DESIGN.md`, and `SECURITY.md`
before changing behavior. No BIP39 passphrase, seed derivation, or wallet.

## Build

- `make` builds `./bip39-dice` in the repo root. Needs only a C11 compiler and
  GNU Make; there is no configure step.
- `src/**/*.c` is auto-discovered (`src/main.c` is linked only into the app),
  and `tests/test_*.c` is auto-discovered. Adding a source file is enough for
  the build, but see the test registration rule below.
- Compilation is strict: C11 with `_GNU_SOURCE`/`_POSIX_C_SOURCE`, plus
  `-Werror -Wconversion -Wshadow -Wpedantic -Wformat=2 -Wstrict-prototypes -Wmissing-prototypes`.
  Add explicit casts; do not weaken the flags.
- `VERSION` and `git rev-parse --short HEAD` are compiled in. `make clean`
  removes `build*/`, `dist/`, the binary, and `SHA256SUMS`; use `make checksums`
  to regenerate the manifest.
- Don't use `make release` as a check: it also signs `SHA256SUMS` with minisign,
  and the private key is not in this repo.

## Tests and checks

- `make test` builds and runs `build/run_tests`; it runs every group. There is
  no single-test filter or target, and the full suite is fast.
- To add a test group, implement `test_<name>` in `tests/test_<name>.c`, declare
  it in `tests/test_util.h`, and add it to the table in `tests/test_main.c`. The
  test file alone will not run.
- The mandatory suite is C-only; there is no external test framework. Test code
  is compiled with the same strict `-Werror` flags as production. Use
  `test_make_tempdir`/`test_cleanup_dir` for filesystem tests.
- App tests drive `app_run()` with in-memory streams and a fake password
  callback (`tests/test_app.c`), not the built binary. The real password prompt
  reads `/dev/tty`, so stdin pipes cannot supply it; `make test-pty` covers that
  path.
- Progress-file tests use reduced scrypt parameters `{14,8,1}`; production uses
  `{17,8,1}` (~128 MiB). Keep tests on reduced parameters.
- `make check` runs `lint -> test -> checksums -> verify`. Run it before
  finishing. Use `make sanitize` for crypto/I/O changes; optional targets are
  `make valgrind`, `make coverage`, and `make fuzz`.
- Current tooling quirk: `make lint` invokes clang-tidy with source paths after
  `--`, so it prints "no input files" and exits 0; cppcheck still runs. Invoke
  clang-tidy directly with sources before `--` when you need it.
- `make fuzz` manually lists its source files; update that list if
  `entropy/dice.c` or `io/input.c` gains a dependency.
- `make validation` is an optional BIP39 cross-check against Python and
  JavaScript oracles. It is not part of `make check` and needs
  `validation/.venv` plus `validation/node_modules` (see
  `validation/README.md`). Pass options with `VALIDATION_ARGS`, e.g.
  `--fuzz-cases 5 --seed 12345`.
- There is no CI workflow in this checkout; local `make check` is the gate. See
  `TESTING.md` for group coverage.

## Generated files and invariants

- Do not hand-edit `src/bip39/wordlist.c`, `src/security/blocklist_data.h`, or
  `tests/bip39_vectors.h`. From the repo root, regenerate with
  `tools/gen_wordlist.py path/to/english.txt` or
  `tools/gen_vectors.py path/to/vectors.json`. The wordlist SHA-256 is pinned in
  tests and in `--version`.
- The production blocklist rejects official BIP39 test vectors and weak entropy.
  Tests call the BIP39 library directly so official vectors stay testable; do
  not disable the blocklist to make a test pass.
- `SHA256SUMS` covers `bip39-dice` and `src/bip39/wordlist.c`; `make check`
  rewrites it.

## Architecture and security

- `src/main.c` is CLI/process setup and signal handling only; the interactive
  flow is the `app_run()` state machine in `src/app.c`. Prompts go to stderr;
  the mnemonic goes to stdout only after explicit confirmation.
- Keep `entropy/`, `bip39/`, and `util/` pure (no printing or filesystem
  access); crypto reads only OS randomness; `app`/`io` wrap them. See
  `DESIGN.md`.
- Preserve security invariants: no secrets in argv, environment, logs, or temp
  files; no network or telemetry; fixed-size (no `malloc`) mnemonic/password
  buffers; wipe secrets with `memzero`/`explicit_bzero`; use
  `secure_write_file`/`secure_read_file` (O_EXCL/O_NOFOLLOW, mode 0600);
  progress files stay authenticated and encrypted. See `SECURITY.md` and
  `docs/PROGRESS_FILE.md`.
- Formatting: clang-format LLVM + Allman braces, 4 spaces, 100 columns,
  right-aligned pointers, includes not sorted. Run `make format`.
