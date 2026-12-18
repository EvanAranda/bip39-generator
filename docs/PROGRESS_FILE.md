# Encrypted Progress File

## Purpose

A dice session can take several minutes. The progress file lets the user stop
and continue later without writing the dice transcript to disk in plaintext.

The file is created only when the user chooses **Pause and save progress**
during dice collection. It is authenticated and encrypted with a password that
is required and never stored.

The file is **not** a BIP39 entropy backup. It contains the dice rounds
collected so far. The final mnemonic does not exist yet.

## Byte layout

All multi-byte integers are big-endian.

```text
Offset  Size  Field
0       8     Magic: "BIP39PRG"
8       1     Format version: 1
9       1     KDF ID: 1 (scrypt)
10      1     AEAD ID: 1 (ChaCha20-Poly1305)
11      1     Word count: 12 or 24
12      2     Total rounds: 16 or 32
14      2     Completed rounds
16      1     scrypt log2(N)
17      1     scrypt r
18      1     scrypt p
19      1     Reserved: 0
20      32    Salt
52      12    Nonce
64      ...   Ciphertext
end-16  16    Poly1305 tag
```

The ciphertext length is exactly:

```text
5 * completed_rounds + 32
```

The first `5 * completed_rounds` plaintext bytes are the dice values, five bytes
per round, each in `1..6`. The final 32 plaintext bytes are the SHA-256 of the
canonical partial transcript.

The complete header (bytes 0 through 63) is authenticated as AEAD associated
data. Changing any header byte invalidates the tag.

## Validation order

The loader checks the following before deriving a key or allocating KDF memory:

1. File is at least 80 bytes.
2. Magic, format version, KDF ID, and AEAD ID match.
3. Word count is 12 or 24.
4. Total rounds is 16 for 12 words or 32 for 24 words.
5. Completed rounds are not greater than total rounds.
6. Reserved byte is zero.
7. KDF parameters are within safe bounds.
8. KDF parameters are not weaker than the production defaults.
9. File length exactly matches the header, ciphertext, and tag.

The KDF parameters are limited to:

- `log2(N)` from 14 to 18;
- `r` from 1 to 16;
- `p` from 1 to 4;
- scrypt working memory at most 256 MiB.

Production saves use `log2(N)=17`, `r=8`, `p=1` (128 MiB). In addition to the
hard bounds above, the production loader refuses any file with `log2(N) < 17`,
`r < 8`, or `p` below the production value; the hard bounds already guarantee
`p >= 1`, so in practice the first two comparisons enforce the policy. Files
with reduced parameters are accepted only by tests that pass the test-only
`allow_weak_kdf` flag; this prevents a modified file from downgrading the work
factor.

After decryption, the loader checks:

- every dice value is in `1..6`;
- the recomputed partial transcript SHA-256 matches the decrypted checksum.

Any authentication failure produces a generic error: wrong password or corrupted
file.

## Cryptographic construction

```text
key = scrypt(password, salt, N, r, p, 32)
ciphertext, tag = ChaCha20-Poly1305(key, nonce, header, plaintext)
```

The salt and nonce are generated with the operating system CSPRNG. They are not
derived from the dice and do not affect the final mnemonic.

Each save uses a fresh salt and nonce. The app refuses to overwrite an existing
progress file, so a new file is always created exclusively.

## Password guidance

- Minimum 12 characters; the interactive input buffer supports up to 255
  characters.
- Spaces and passphrases are allowed.
- The password is read with terminal echo disabled.
- It is not a BIP39 passphrase and does not change the mnemonic.
- Losing the password loses the progress. There is no recovery path.
- The file is only as strong as the chosen password. Use a long, unique
  passphrase.

## Metadata leakage

The following are not encrypted:

- the file name;
- the file size (which reveals the number of completed rounds);
- timestamps;
- the fact that an encrypted progress file exists.

Use a private directory and a generic filename if this metadata matters.

## Deleting the file

After a successful resume, the app offers to delete the progress file. Deletion
is best-effort. SSD wear leveling, journaling filesystems, snapshots, and
backups may retain copies of the encrypted file. Because the file is encrypted,
those copies do not expose the dice rounds without the password.
