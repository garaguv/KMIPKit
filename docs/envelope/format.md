# The format of sealed data

What [envelope encryption](../envelope.md) writes, byte by byte, version 1.
Every number is big-endian. The code is
[`crates/kmipkit/src/envelope.rs`](../../crates/kmipkit/src/envelope.rs);
why it is so, [decision 0043](../decisions/0043-envelope-encryption.md). There are two
suites: this page describes suite 1, and [suite 2](#suite-2) by what it changes.

```text
+------------------- fixed part, 76 bytes --------------------+
| magic "KKEV" (4) | version 1 (1) | suite (1)   | flags 0 (2) |
| segment size (4) | salt (32) | key commitment (32)          |
+------------------- key part, replaced by a rewrap ----------+
| method 1 (1) | identifier length (2) | identifier (UTF-8)    |
| IV length (1) | IV | tag length (1) | tag                    |
| wrapped key length (2) | wrapped data key                    |
+------------------- payload --------------------------------+
| segment 0 | segment 1 | ... | last segment                  |
+-----------------------------------------------------------+
```

## The fixed part

| Bytes | Field | Value |
|---|---|---|
| 0-3 | Magic | `KKEV` (`4b 4b 45 56`). |
| 4 | Version | 1. Another is refused. |
| 5 | Suite | 1: AES-256-GCM for the payload, HKDF-SHA-256 to derive its keys. 2, from 1.5.0 on: AES-256-GCM with nonces made by the module, KBKDF ([below](#suite-2)). Another is refused. |
| 6-7 | Flags | 0. Any bit set is refused. |
| 8-11 | Segment size | Bytes of data per segment, 16 to 16 777 216 (16 MiB); 65 536 by default. |
| 12-43 | Salt | 32 random bytes from OpenSSL, new for every message. |
| 44-75 | Key commitment | 32 bytes derived from the data key ([below](#keys)). |

The first 12 bytes (magic to segment size) are the **bound part**: the
additional data of the KMS's encryption of the data key.

## The key part

| Field | Size | Bounds |
|---|---|---|
| Method | 1 | 1: the data key encrypted by the KMS with *Encrypt*, AES-GCM. Another is refused. |
| Identifier length, identifier | 2, then that many | The *Unique Identifier* of the KMS key, 1 to 1024 bytes, UTF-8, without a zero byte. |
| IV length, IV | 1, then that many | 1 to 64 bytes: the *IV/Counter/Nonce* of the KMS's *Encrypt* (12 bytes, chosen by the client). |
| Tag length, tag | 1, then 16 | Always 16 bytes: its *Authenticated Encryption Tag*, whole. A shorter one is refused: a KMS may accept it, and it is easier to guess. |
| Wrapped key length, wrapped key | 2, then that many | 1 to 1024 bytes: the data key as the KMS encrypted it (32 bytes with GCM). |

A length of zero or beyond its bound, and data that ends inside the
header, are refused before the KMS is asked anything. A rewrap writes a
new key part and leaves the fixed part and the payload as they are.

The data key is wrapped by *Encrypt* with the KMS key, *Cryptographic
Parameters* {AES, GCM}, the IV, and the bound part as *Authenticated
Encryption Additional Data*; it is unwrapped by *Decrypt* with the same.
The bound part and not the whole fixed part, so that a data key reused for
several messages ([envelope.md](../envelope.md#reusing-a-data-key-and-caching-opened-ones))
needs one *Encrypt* only: the salt and the commitment differ from message
to message. What ties the key part to its message is the commitment.

## Keys

In suite 1. The data key is 32 random bytes from OpenSSL. Three values are derived
from it with HKDF-SHA-256 (RFC 5869), the salt of the fixed part as salt,
and as *info* the ASCII text

```text
KMIPKit envelope|version 1|suite 1|segment <segment size in decimal>|<label>
```

| Label | Length | What it is |
|---|---|---|
| `payload key` | 32 | The AES-256-GCM key of the segments. |
| `key commitment` | 32 | Written in the fixed part. |
| `nonce prefix` | 7 | The first 7 bytes of every nonce. |

Opening derives the commitment from the data key the KMS gave back and
compares it with the fixed part's in constant time, before anything is
decrypted: a key part taken from other data, or a data key that is not
this data's, fails there. The commitment also makes the payload open with
one data key only, which AES-GCM alone does not promise.

## The payload: STREAM

In suite 1. The data is cut in segments of the segment size; the last has from 1 byte
to the segment size, or is empty if the data is. A reader of suite 1 also accepts an
empty last segment after full ones, although nothing that seals writes it: 1.x always
did, and what it reads is read for ever. Suite 2 refuses it. Each segment is
encrypted with AES-256-GCM:

- **key**: the payload key;
- **nonce** (12 bytes): the nonce prefix (7), the number of the segment
  counting from 0 (4, big-endian), and 1 for the last segment or 0 for any
  other (1);
- **additional data**: the fixed part (76 bytes) followed by the SHA-256
  of the context (32 bytes). The context itself is not stored;
- **written**: the ciphertext, then its 16-byte tag.

So every segment but the last is `segment size + 16` bytes, and the last
from 16 to that. What this refuses, and how:

| Change | Why it fails |
|---|---|
| A bit of the payload, of the salt or of the commitment | Its tag, or the commitment. |
| A bit of the bound part | The KMS's tag (its additional data), or the format. |
| The context | The SHA-256 of the context is in every segment's additional data. |
| Data cut at a segment's edge | The segment that is now last was sealed as not last. |
| A segment lost, repeated or moved | Its number is in its nonce. |
| Bytes added after the end | They become part of the last segment, whose tag fails. |
| No segment at all | Every message has at least one, the last. |
| Another key part (another message's, another key) | The commitment; or the envelope does not accept the key. |

A message has at most 2^32 segments.

## Suite 2

From 1.5.0 on. The fixed part and the key part are those above, with 2 in the byte of
the suite. The keys and the payload are others.

**Keys.** Two values of 32 bytes are derived from the data key with KBKDF (NIST SP
800-108) in counter mode with HMAC-SHA-256, a counter of 32 bits before the rest and the
length at the end. One block is enough, so each is

```text
HMAC-SHA-256(data key, 00000001 || label || 00 || context || 00000100)
```

- **label**: the ASCII text `KMIPKit envelope payload key`, for the AES-256-GCM key of the
  segments, or `KMIPKit envelope key commitment`, for the commitment of the fixed part;
- **context**: the first 44 bytes of the fixed part, from the magic to the salt.

The commitment is compared in constant time before any segment is decrypted. There is no
nonce prefix.

**Payload.** Each segment is written as

```text
nonce (12) | ciphertext (as long as its data) | tag (16)
```

- **key**: the payload key;
- **nonce**: 96 random bits that OpenSSL makes inside its provider when it encrypts, and
  that the writer reads back. The writer never gives one;
- **additional data**, 113 bytes:

| Bytes | What |
|---|---|
| 0-75 | The fixed part |
| 76-107 | SHA-256 of the context |
| 108-111 | The number of the segment, from 0 |
| 112 | 1 for the last segment, 0 for any other |

**How the data is cut**, with S the segment size. There is one way only:

- no data is one segment of 0 bytes;
- otherwise every segment but the last has exactly S bytes, and the last has 1 to S. Data
  that is a multiple of S ends in a full segment, not in an empty one;
- at most 2^32 segments.

| Bytes of data, S = 16 | Segments | Bytes of the payload |
|---|---|---|
| 0 | 0 | 28 |
| 1 | 1 | 29 |
| 15 | 15 | 43 |
| 16 | 16 | 44 |
| 17 | 16, 1 | 73 |
| 31 | 16, 15 | 87 |
| 32 | 16, 16 | 88 |
| 33 | 16, 16, 1 | 117 |

**Reading.** The end mark and the number are not written: the reader counts, and finds which
segment is the last.

- It gathers S + 28 bytes, or less if the data ends there. A short read is not the
  end; an error of reading is an error, not the end.
- It reads the next one before it decrypts this one. If there is none, this is the last.
- The end of what it is given is the end of the sealed data.
- A segment of less than 28 bytes, and an empty last segment that is not the only one, are
  refused, the second even if its tag is right.
- A failure at any point means that all that was given out before has to be thrown away.

| Change | Why it fails |
|---|---|
| A segment moved, repeated or lost | The number the reader expects is not the one in its additional data. |
| Data cut at a segment's edge | The segment that is now last was sealed with the mark 0, and is read with 1. |
| Data cut inside a segment | Its tag, or it is shorter than 28 bytes. |
| Bytes added after the end | The segment sealed as last is read as not last, or its tag fails. |
| A nonce changed, or two exchanged | The tag. A nonce is not a secret. |
| A segment of other sealed data, also with the same data key and context | Another salt: another key, and another fixed part. |
| The suite byte changed | The KMS's tag, and the commitment. |

## Test vectors

[`vectors/`](vectors/vectors.txt) holds sealed data with its data key, salt,
context and plaintext, written by the test `write_vectors` of
`crates/kmipkit/src/envelope.rs` with fixed salts and keys, so that they
are the same each time:

- `valid <file> <segment size> <data key> <salt> <context> <plaintext>`
  (hexadecimal; `-` is empty): data of 0, 1, 15, 16, 17, 48 and 52 bytes
  in segments of 16, and 52 bytes in segments of 64 KiB. Their KMS key is
  `vector-kms-key`, and their key part has a stand-in IV, tag and wrapped
  key: the data key is given instead.
- `invalid <file> <what>`: a magic, a version, a suite, flags, a segment
  size, a method, an identifier length, an identifier with a zero byte or a
  tag length that are refused, a header cut short, and a header with no
  payload.

The vectors of suite 2 are in [`vectors/suite-2/`](vectors/suite-2/vectors.txt), written by
the same test with fixed keys, salts and nonces. Their key part is real: the data key is
encrypted with the KMS key of the first line, so a server that has it opens them.

- `kms-key <identifier> <key>`: that KMS key, AES of 256 bits. It is not a secret;
- `valid <file> <segment size> <data key> <salt> <context> <plaintext>`: as above. Data of
  the lengths of the table, in segments of 16, and more in segments of another size;
- `changed <file> <context> <what>`: sealed data with a change that only opening finds: a
  segment moved, lost, repeated, cut, or of other data, a changed nonce, end mark, tag, suite or salt;
- `invalid <file> <context> <what>`: a payload that cannot be cut as the format says, which
  `info` refuses too. The context is the right one: it is not why opening fails.

The tests of every language open them against a test server that has that KMS key: the valid ones
give their data, and the others fail with the kind `Integrity`. OpenSSL makes the nonces of suite 2,
so sealing does not give the same bytes twice.

In suite 1, the Rust tests seal each valid vector again from its data key and salt and
get the same bytes, and open it; the tests of every language read each
file's `info` and check what it says, and that the invalid ones are
refused with the kind `Integrity`.
