# 0071. Envelope suite 2: nonces made inside the cryptographic module, and a key derivation for symmetric keys

**Status:** Accepted · 2026-12-26. Adds to
[0043](0043-envelope-encryption.md) (the format, whose suite field was left for
this) and [0054](0054-limits-of-a-reused-data-key.md) (the limits stay)

## Context

Sealing in suite 1 gives AES-256-GCM a nonce made by the library: 7 derived
bytes, the number of the segment and an end mark. It never repeats, and it is
safe. But NIST SP 800-38D (sections 8.2.1 and 8.2.2) and the Implementation
Guidance of FIPS 140-3 (C.H) want the cryptographic module itself to make the
nonce when it encrypts. What a module says of a nonce from outside is its own:
OpenSSL's FIPS provider, from 3.5 on,
[reports the encryption](https://docs.openssl.org/3.5/man7/EVP_CIPHER-AES/) as not
approved. Another module has its own security policy.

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

The fixed part and the key part are those of [format.md](../envelope/format.md), with every
bound written there (segments of 16 to 16 777 216 bytes, a new random salt of 32 bytes for
each message, the lengths of the key part). Suite 2 changes the suite byte, how the keys are
derived and the payload, and nothing else. Every number is big-endian.

```text
+------------------- fixed part, 76 bytes --------------------+
| magic "KKEV" (4) | version 1 (1) | suite 2 (1) | flags 0 (2) |
| segment size (4) | salt (32) | key commitment (32)          |
+------------------- key part, as in suite 1 -----------------+
+------------------- payload --------------------------------+
| nonce (12) | ciphertext (S)            | tag (16)           |  segment 0
| ...                                                         |
| nonce (12) | ciphertext (1 to S)       | tag (16)           |  last segment
+-----------------------------------------------------------+
```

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
fixed part. When opening, once the KMS (or the cache) has given the data key, the commitment is
compared in constant time before any segment is decrypted. There is no nonce prefix.

**How the data is cut.** S is the segment size, in bytes of data. There is one way only:

- No data is one segment of 0 bytes.
- Otherwise every segment but the last has exactly S bytes, and the last has 1 to S. Data that is
  a multiple of S ends in a full segment, not in an empty one.
- At most 2^32 segments.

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

**A segment** is encrypted with AES-256-GCM: the payload key; the nonce OpenSSL
makes, 96 bits; a tag of 16 bytes; and 113 bytes of additional data:

| Bytes | What |
|---|---|
| 0-75 | The fixed part |
| 76-107 | SHA-256 of the program's context |
| 108-111 | The number of the segment, from 0 |
| 112 | 1 for the last segment, 0 for any other |

**Reading.** The end mark is not written: the reader finds which segment is the last, and says so
in the additional data.

- It gathers `S + 28` bytes, or less if the data ends there. A short read is not the end; an error
  of reading is an error, not the end.
- It reads the next one before it decrypts this one. If there is none, this is the last.
- The end of what it is given is the end of the envelope. Two envelopes one after the other need
  something of the program's to separate them.
- A segment of less than 28 bytes, and **an empty last segment that is not the only one, are refused**,
  the second even when its tag is right: no sealer writes it.
- A failure at any point means that everything given out before has to be thrown away.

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
| An empty segment added at the end | Its tag; and a reader refuses an empty last one after others. |
| A segment of another envelope, also one that shares the data key or the context | Another salt: another payload key, and another fixed part in the additional data. |
| The nonce of a segment, or two nonces exchanged | The tag. The nonce is stored in the clear, as it may be: GCM needs it unique, not secret. |
| The suite byte changed, 1 for 2 or 2 for 1 | The KMS's tag, since the suite is in its additional data; and the commitment, which is derived with it. With a data key in the cache, the bound part no longer matches, and the KMS is asked. |
| The key part of another envelope | The commitment. |
| One payload that opens under two data keys | They would need equal commitments, which is a collision of SHA-256 (below). |

A stream gives out each segment once its tag is verified, and learns only at the end
if the data was cut, as in suite 1: the same warning applies.

**Why equal commitments are a collision.** HMAC is `SHA-256((key xor opad) || inner hash)`. A data key
has 32 bytes, less than a block of SHA-256, so two different keys give two different values of
`key xor opad`, and two different inputs to that outer SHA-256. The same output is a collision of SHA-256.

## The limits

SP 800-38D (section 8.3) allows 2^32 encryptions under one key with random nonces of 96 bits, in all
the places that use the key together. There are three keys here:

| Key | What it encrypts | Its limit |
|---|---|---|
| Payload key | The segments of one message. Each message has its own. | 2^32 segments, and the format has no number for one more. |
| Data key | Nothing: keys are derived from it. | Those of [0054](0054-limits-of-a-reused-data-key.md) when it is reused. |
| KMS key | The data keys: one for each message sealed without reuse, and one for each rewrap, of every program that uses it. | 2^32 in all. Nobody counts them: it is for who runs the KMS, by rotating the key. Reuse makes them fewer. As in suite 1. |

**Equal nonces in one message.** For n segments, with nonces that are random and independent, the
probability that two are equal is less than n^2 / 2^97:

| One message, segments of 64 KiB | Segments | Upper bound for two equal nonces |
|---|---|---|
| Up to 64 KiB | 1 | cannot happen |
| 1 GiB | 2^14 | < 2^-69 |
| 1 TiB | 2^24 | < 2^-49 |
| 256 TiB, the most with this size | 2^32 | < 2^-33 |

**In suite 1 that column is zero.** Suite 2 is not safer: for huge messages it is a
little less so. An equal pair would show the difference between those two segments and
let segments of that message be forged. Larger segments make it rarer:
with 1 MiB, 1 TiB gives less than 2^-57. This is why suite 2 is for who needs the approval, and
is not presented as better.

**Reuse of a data key.** Each message derives a payload key from its own salt, so the
messages of one data key do not add their nonces up. The limits of 0054 stay as they are: off by
default; when on, 1 GiB unless told otherwise, and never more than 2^32 messages and 2^40 bytes. The
limit of bytes decides whether a message may share the key. The size of a stream is known only at
the end and counts then, so one stream can pass it; nothing else uses its data key until it ends. The setting
`suite` lets go of the data key that is kept, as `segment_size` does: the KMS bound it to the other
suite.

**Bytes under one key.** The limits of the data are those of suite 1. Each segment authenticates one
block of 16 bytes more (113 bytes of additional data and not 108).

## What it costs

12 bytes for each segment, and one random number for each from OpenSSL. In all, with the header
(179 bytes, for a KMS key identifier of 36 bytes, an IV of 12 and a wrapped key of 32):

| Data | Suite 1 adds | Suite 2 adds |
|---|---|---|
| One segment | 195 bytes | 207 bytes |
| 1 GiB in segments of 64 KiB | 262 323 bytes | 458 931 bytes (0.04 %) |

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
key, which has another label. That is another assumption than the one that ties a message to one data key.

## What each part does with it

| Part | With suite 2 |
|---|---|
| `seal`, `seal_stream`, `seal_file` | Write the suite of the setting. |
| `open`, `open_stream`, `open_file` | Read both, by the data's own suite byte. An envelope may have opened data keys of both in its cache. |
| `info`, `info_file` | Read both. The size of the data is that of the payload less 28 bytes for each segment (16 in suite 1). A payload that cannot be cut as above, or with more than 2^32 segments, is refused. It says what the data says of itself: nothing is authenticated. |
| `rewrap`, `rewrap_file`, `rewrap_files` | **The data stays in its suite**, whatever the setting: the commitment is checked with it, the data key is encrypted again with the 12 bytes the data has, and the payload is copied without looking at its tags. `rewrap_files` leaves alone a file already under the key. To change the suite, open and seal again. |
| [Encrypted columns](0049-field-encryption.md) | Use the program's envelope: its setting decides for new values, and old ones go on opening. Each takes 12 bytes more for each segment, 16 characters in base64 (a value of up to 64 KiB is one segment): a column with a tight length needs a look. NULL stays NULL. |
| [Blind index](0056-blind-index.md) | The fingerprint does not change: it is HMAC-SHA-256. Its key is sealed by the envelope, so with its suite. |
| [Moving keys between servers](0062-moving-keys-between-servers.md) | Nothing: it writes no envelope. |
| The KMS and the policies | The same *Encrypt* and *Decrypt*. |

## What an older library says

1.1.0 to 1.4.0 refuse suite 2 with the kind `Integrity`, before asking the KMS: `this is not
sealed data KMIPKit can open: its suite, 2, is not known`. So every program that reads is
updated first, and only then does one write suite 2.

## Which OpenSSL has it

The library needs OpenSSL 3.0 or later ([platforms](../platforms.md)). Both things are in all of them:

| | A nonce made inside when none is given | KBKDF, in counter mode with these defaults |
|---|---|---|
| 3.0.0 | Its [source](https://github.com/openssl/openssl/blob/openssl-3.0.0/providers/implementations/ciphers/ciphercommon_gcm.c) | Its [manual](https://docs.openssl.org/3.0/man7/EVP_KDF-KB/): new in 3.0 |
| 3.5.5 | Run | Run |
| The provider of 3.6.3 | Run | Run |
| 4.1.0 | Its source | Its source |

An OpenSSL can be built without KBKDF, and a program can turn on a provider that has not one of the two. Then
what is asked of suite 2, sealing or opening, fails with the kind `Configuration`: `the OpenSSL in use cannot do the
envelope's suite 2`, and OpenSSL's reason. Suite 1 goes on. There is no other way to get a nonce, so none
is ever made another way. Before 3.0, and in the libraries that come from OpenSSL and have no `EVP_KDF`, KMIPKit does not compile.

## `unsafe` in the library, in one file

The crate `openssl` can start an encryption without a nonce, but has no function to read the
one OpenSSL made, and none for KBKDF. Both need `unsafe`, which the library did
not have. They are in one file, `crates/kmipkit/src/module.rs`, with two functions, beside those that
ask for [the state of the FIPS module](0072-the-state-of-the-fips-module.md); the rest of the
crate stays without: the compiler refuses it, and `cargo xtask check` refuses a file that
allows it to itself. They know nothing of envelopes, and the C test program calls them under the sanitizers. What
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
  so are the changed ones, which must fail. The vector of an unknown suite, which had the
  number 2, takes one that nobody has.
