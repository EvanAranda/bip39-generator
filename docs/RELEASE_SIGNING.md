# Release Checksums and Signing

## Build the checksum manifest

```sh
make checksums
```

This creates `SHA256SUMS` containing the SHA-256 of the `bip39-dice` binary and
the generated wordlist source. Verify it with:

```sh
make verify-checksums
```

## Generate a signing key

Use a dedicated release key, not a personal key. For example:

```sh
minisign -G -p release.pub -s release.key
```

Keep `release.key` offline and never commit it. Commit or publish only
`release.pub`.

## Sign a release

```sh
make sign MINISIGN_KEY=/secure/path/release.key
```

This creates `SHA256SUMS.minisig`.

## Verify a release

The public key is a base64 string. Pass it to the Makefile:

```sh
make verify-signature MINISIGN_PUBKEY='RWQ...'
```

Or use minisign directly:

```sh
minisign -Vm SHA256SUMS -P 'RWQ...'
```

The public key must be obtained from a trusted channel separate from the binary.
A signature checked against a key downloaded from the same server as the binary
does not protect against a compromised server.

## Release checklist

1. Build from a clean checkout.
2. Run `make check`.
3. Run `make sanitize` and `make test-pty` where available.
4. Run `make checksums`.
5. Sign `SHA256SUMS` with the release key.
6. Publish the binary, `SHA256SUMS`, `SHA256SUMS.minisig`, and the public key.
7. Publish the source tarball and its checksum from `make dist`.
