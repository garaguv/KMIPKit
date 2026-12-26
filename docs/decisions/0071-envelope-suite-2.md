# 0071. Envelope suite 2: nonces made inside the cryptographic module, and a key derivation for symmetric keys

**Status:** Accepted · 2026-12-26. Adds to
[0043](0043-envelope-encryption.md) (the format, whose suite field was left for
this) and [0054](0054-limits-of-a-reused-data-key.md) (the limits stay)

## Context

Sealing in suite 1 gives AES-256-GCM a nonce made by the library: 7 derived
bytes, the number of the segment and an end mark. It never repeats, and it is
safe. But NIST SP 800-38D (sections 8.2.1 and 8.2.2) and the Implementation
Guidance of FIPS 140-3 (C.H) want the cryptographic module itself to make the
nonce when it encrypts. OpenSSL's FIPS provider therefore
[does not count](https://docs.openssl.org/3.5/man7/EVP_CIPHER-AES/) that
encryption as an approved service.

There is a second doubt. Suite 1 derives its keys with HKDF. NIST lists HKDF
under SP 800-56C, which is for the secret that a key agreement leaves. For a key
that is already a symmetric key, its document is SP 800-108. OpenSSL's indicator
says "approved" to both. Red Hat, for the module of its own system,
[wrote](https://bugzilla.redhat.com/show_bug.cgi?id=2114772) that NIST does not
take HKDF as a general derivation, as those of SP 800-108 are.

The bytes of a format cannot be changed once they are written, so both are settled here.

## Decision

1. **Suite 2 is the same format, version 1, with three changes**: who makes the
   nonce and where it is kept, what the additional data of a segment holds, and
   the key derivation.
2. **The nonce of each segment is made by OpenSSL**, inside the provider that
   encrypts: the encryption is started without a nonce, and the 12 random bytes
   OpenSSL used are read afterwards and written before the ciphertext. The
   library never gives one: there is no function, and no test hook, that does.
3. **The segment's number and the end mark go in the additional data.**
4. **The keys come from KBKDF** (SP 800-108, counter mode, HMAC-SHA-256), as
   OpenSSL's provider computes it.
5. **Suite 1 stays the default.** Programs with 1.4.0 or before cannot read
   suite 2. A program chooses with one setting, `suite`, in every language, and
   `--suite` in the command line. No setting is needed to read: the suite is in the
   data.
6. **The key part does not change**, nor what the KMS is asked.

## The bytes

```text
+------------------- fixed part, 76 bytes --------------------+
| magic "KKEV" (4) | version 1 (1) | suite 2 (1) | flags 0 (2) |
| segment size (4) | salt (32) | key commitment (32)          |
+------------------- key part, as in suite 1 -----------------+
| ...                                                         |
+------------------- payload --------------------------------+
| nonce (12) | ciphertext (1 to segment size) | tag (16)      |  segment 0
| nonce (12) | ciphertext                     | tag (16)      |  segment 1
| ...                                                         |
+-----------------------------------------------------------+
```

Every number is big-endian. "Segment size" counts bytes of data, as in suite 1:
every segment but the last takes `segment size + 28` bytes, and the last from 28
(no data) to that. A message has at least one segment and at most 2^32.

**Keys.** The data key is 32 random bytes from OpenSSL. Two values are derived from it,
of 32 bytes each, with KBKDF in counter mode, HMAC-SHA-256, a counter of 32 bits
before the rest, and the length at the end. One block is enough for each, so each is

```text
HMAC-SHA-256(data key, 00000001 || label || 00 || context || 00000100)
```

- **label**: the ASCII text `KMIPKit envelope payload key` or
  `KMIPKit envelope key commitment`;
- **context**: the first 44 bytes of the fixed part (magic, version, suite, flags,
  segment size and salt).

The first is the AES-256-GCM key of the segments, the second is written in the
fixed part. When opening, the commitment is compared in constant time before
anything is decrypted. There is no nonce prefix.

**A segment** is encrypted with AES-256-GCM: the payload key; the nonce OpenSSL
makes, 96 bits; a tag of 16 bytes; and 113 bytes of additional data:

| Bytes | What |
|---|---|
| 0-75 | The fixed part |
| 76-107 | SHA-256 of the program's context |
| 108-111 | The number of the segment, from 0 |
| 112 | 1 for the last segment, 0 for any other |

**The KMS** encrypts the data key with the first 12 bytes of the fixed part as
additional data, as in suite 1. They hold the suite.

## Why it resists

All segments of a message, and no other data, are encrypted under its payload key,
since the salt is new for each message. AES-GCM lets nobody without the key make a
new nonce, additional data, ciphertext and tag that verify. So whoever opens accepts only what the sealer wrote,
each with the additional data it was written with; and for each number the sealer
wrote one segment, with one end mark.

| Change | Why it fails |
|---|---|
| Segments in another order, one repeated, one lost | The reader counts. The number it expects is not the one in the segment's additional data. |
| Cut at the edge of a segment | The segment that is now last was sealed with the mark 0, and is read with 1. |
| Cut inside a segment | Its tag, or it is shorter than 28 bytes. |
| Bytes added after the end | The last segment is no longer the last: it was sealed with 1 and is read with 0. If it was a short one, they become part of it and its tag fails. |
| No segment | A message has one at least. |
| A segment of another envelope, also one that shares the data key or the context | Another salt: another payload key, and another fixed part in the additional data. |
| The nonce of a segment, or two nonces exchanged | The tag. The nonce is stored in the clear, as it may be: GCM needs it unique, not secret. |
| The suite byte changed, 1 for 2 or 2 for 1 | The KMS's tag, since the suite is in its additional data; and the commitment, which is derived with it. With a data key in the cache, the bound part no longer matches, and the KMS is asked. |
| The key part of another envelope | The commitment. |
| One payload that opens under two data keys | They would need equal commitments: a collision of SHA-256. |

A stream gives out each segment once its tag is verified, and learns only at the end
if the data was cut, as in suite 1: the same warning applies.

## The limits

**Segments under one key.** With random nonces of 96 bits, SP 800-38D (section 8.3) allows
2^32 encryptions under one key. A payload key encrypts one message, and a message has at
most 2^32 segments, so the format cannot pass it. Nothing has to be counted between
messages. For n segments, two nonces are equal with a probability below n^2 / 2^97:

| One message, segments of 64 KiB | Segments | Two equal nonces |
|---|---|---|
| Up to 64 KiB | 1 | cannot happen |
| 1 GiB | 2^14 | 2^-69 |
| 1 TiB | 2^24 | 2^-49 |
| 256 TiB, the most | 2^32 | 2^-33 |

**In suite 1 that column is zero.** Suite 2 is not safer: for huge messages it is a
little less so. An equal pair would show the difference between those two segments and
let segments of that message be forged. Larger segments make it rarer:
with 1 MiB, 1 TiB gives 2^-57. This is why suite 2 is for who needs the approval, and
is not presented as better.

**Reuse of a data key.** Each message derives a key from its own 32-byte salt, so the
messages of one data key do not add their nonces up. The ceilings of 0054 (2^32 messages,
2^40 bytes) and its defaults stay. The setting `suite` lets go of the data key that is
kept, as `segment_size` does: the KMS bound it to the other suite.

**Bytes under one key.** As in suite 1: the message has the same bytes and the same blocks.

## What it costs

12 bytes for each segment, and one random number for each from OpenSSL:

| Data | Suite 1 adds | Suite 2 adds |
|---|---|---|
| A field, one segment, KMS key identifier of 36 bytes | 195 bytes | 207 bytes |
| 1 GiB in segments of 64 KiB | 256 KiB | 448 KiB (0.04 %) |

## The key derivation: SP 800-56C or SP 800-108

SP 800-108, by KBKDF. The data key is a random symmetric key, not the secret of a key
agreement, and that is the document for deriving keys from one. The strength is the same:
both are one or two HMAC-SHA-256. HKDF's first step, which evens out a secret that is not
uniform, does nothing for 32 bytes that already are.

Measured with OpenSSL 3.5.5 and the FIPS provider of 3.6.3: `KBKDF` with a key of 32 bytes
works and its indicator says approved, and it gives the same bytes as the HMAC written
above. That line makes it possible to read the format with any library that has HMAC.

The commitment is derived with the same function and is then public. Under
the assumption that HMAC-SHA-256 is a pseudorandom function, it says nothing of the payload
key, which has another label.

## What each part does with it

| Part | With suite 2 |
|---|---|
| `seal`, `seal_stream`, `seal_file` | Write the suite of the setting. |
| `open`, `open_stream`, `open_file`, `info` | Read both, by the data's own suite byte. An envelope may have opened data keys of both in its cache. |
| `rewrap`, `rewrap_files` | Copy the payload, so **the data stays in its suite**, whatever the setting. The data key is encrypted again with the bound part the data has. To change the suite, open and seal again. |
| [Encrypted columns](0049-field-encryption.md) | Use the program's envelope: its setting decides for new values, and old ones go on opening. Each value takes 12 bytes more, 16 characters in base64: a column with a tight length needs a look. |
| [Blind index](0056-blind-index.md) | The fingerprint does not change: it is HMAC-SHA-256. Its key is sealed by the envelope, so with its suite. |
| [Moving keys between servers](0062-moving-keys-between-servers.md) | Nothing: it writes no envelope. |
| The KMS and the policies | The same *Encrypt* and *Decrypt*. |

## What an older library says

1.1.0 to 1.4.0 refuse suite 2 with the kind `Integrity`, before asking the KMS: `this is not
sealed data KMIPKit can open: its suite, 2, is not known`. So every program that reads is
updated first, and only then does one write suite 2.

## `unsafe` in the library, in one file

The crate `openssl` can start an encryption without a nonce, but has no function to read the
one OpenSSL made, and none for KBKDF. Both need `unsafe`, which the library did
not have. They are in one file, `crates/kmipkit/src/module.rs`, with two functions; the rest of the
crate stays without, and the compiler checks it (`deny`, and that file alone allows it). What
else there was:

- **A crate of its own** for those two functions. The same code, further from who reads it,
  and one more package to publish.
- **Getting the nonce back by arithmetic**, without `unsafe`: decrypting the first block of the key
  stream gives it. It needs a segment of 16 bytes or more, and nobody would want to audit it.
- **A nonce from OpenSSL's random generator, given back to the encryption.** Its bytes are as good, but
  OpenSSL sees a nonce from outside, which is what suite 2 is for avoiding.

## What was considered and left out

- **AES-CTR or CBC with HMAC**, whose approval does not depend on who makes the nonce. Slower,
  two keys and an order to get right, to replace an algorithm that every module has.
- **Nonces of the deterministic construction** (SP 800-38D, 8.2.1) made by the module: OpenSSL
  has it only for TLS.
- **Binding the segment to the tag of the one before.** The number and the mark already refuse
  each change, and a segment can still be verified on its own.
- **Suite 2 as the default.** Every reader older than 1.5.0 would stop reading. A later major version
  can look at it again.
- **The suite in `info`.** It is byte 5 of the data, and nothing needs it to open.

## What stays open

- **The nonce that encrypts the data key is still made by the client** (OpenSSL's random
  generator) and sent to the KMS, in both suites: two servers refuse the request without one
  ([0043](0043-envelope-encryption.md), point 5). That encryption is a service of the KMS's module, and whether it
  counts there is for its certificate. The key part keeps whatever nonce the KMS says, so
  letting the KMS choose would be a setting and not a new format.
- **Approved is what a laboratory says**, of a validated module and a whole system. Here
  only what OpenSSL reports is measured ([FIPS 140](../fips.md)).

## Consequences

- One new setting, `suite`, in every language; a C function, `kmip_envelope_set_suite`. The bindings
  need a C library of 1.5.0 for it, and for reading suite 2.
- Two suites are read for ever.
- Test vectors of suite 2 are opened in every language with a KMS key of known value, and
  so are the changed ones, which must fail.
