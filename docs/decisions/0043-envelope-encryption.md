# 0043. Envelope encryption: a format of its own, sealed here, the data key wrapped by the KMS

**Status:** Accepted · 2026-12-17. Adds to
[0018](0018-errors-have-a-kind-with-a-number.md) (a fifteenth kind) and
[0019](0019-the-c-abi.md). Makes the envelope that
[0036](0036-crypto-agility-a-package-of-its-own.md) left out

## Context

A program that encrypts data with a KMS has two choices. It can send the
data to the KMS (*Encrypt*), one call per value, the data on the network
and in the KMS, with sizes the KMS limits. Or it can encrypt here with a key
the KMS protects, which is what every cloud KMS recommends and every
program ends up writing on its own: a random key, AES-GCM, the key
encrypted by the KMS, both stored together. Written by each program, it
gets the nonces, the truncation of streams, the binding of the data to its
place and the rotation of the KMS key wrong in different ways.

## Decision

1. **A format of KMIPKit's, versioned and documented**
   ([format.md](../envelope/format.md)), with test vectors that every
   language's tests read. A fixed part (magic, version, suite, flags,
   segment size, salt, key commitment), a key part that a rewrap replaces,
   and the payload. Every length is bounded; unknown versions, suites,
   flags and methods are refused.
2. **The payload is STREAM** (Hoang, Reyhanitabar, Rogaway, Vizár, 2015):
   AES-256-GCM segments of 64 KiB, a nonce of a derived prefix, the
   segment's number and a flag for the last. Truncation, reordering, a lost
   or added segment and a message without any are refused (no data is one
   empty segment). Memory stays at two
   segments whatever the size.
3. **Keys by HKDF-SHA-256** from a 32-byte data key and a fresh salt, with
   texts that name the format, version, suite and segment size: the payload
   key, the nonce prefix, and a **key commitment** compared in constant
   time before anything is decrypted, because AES-GCM alone lets one
   ciphertext open under two keys.
4. **A context, authenticated and never stored**: its SHA-256 and the fixed
   part are the additional data of every segment. Data copied to another
   place does not open there.
5. **The data key is wrapped by the KMS with *Encrypt*, AES-GCM**, the
   bound part of the fixed part as additional data, and an IV chosen here:
   Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse additional data
   without one ("missing IV"), Eviden KMS (formerly Cosmian KMS) takes either. AES Key Wrap is
   not offered, since no server measured needs it; the method is a field,
   so it can come later as a setting. There is no unauthenticated mode.
6. **Strict about keys.** The identifier in the data is not trusted: an
   envelope opens with its own key and those it is told to accept;
   accepting any is a setting of its own.
7. **Reuse of a data key and a cache of opened ones exist, off by
   default**, each bounded by a count and a time. Reuse is safe for the
   payload because every message derives its own key from a fresh salt;
   what it costs is said where it is set.
8. **One implementation.** Rust does the cryptography (OpenSSL's AES-GCM,
   HKDF and random); the C ABI exposes it with streams by callbacks and
   files by path; every binding calls the C ABI. It goes through the
   client's own calls, so the request hook, the policies, the logs and the
   settings apply. It is synchronous only.
9. **A new error kind, `Integrity` (15)**, for data that does not open,
   with one text that does not say whether the data, the context or the
   key is at fault. Settings, keys not accepted and files are
   `Configuration`.
10. **Files are written beside their target** and renamed at the end;
    opened data goes to a file only its owner may read (Unix), and a
    failure removes it.

## What was considered and left out

- **An existing format** (Tink's streaming AEAD, age, JWE, CMS). Each
  either needs a library none of the bindings has, or was made for another
  key model (recipients, passwords); none has the KMIP key part. Their
  ideas are taken: STREAM is Tink's and age's construction.
- **The whole fixed part as the KMS's additional data.** It would bind the
  wrapped key to one message, so a reused data key would need one
  *Encrypt* per message, which is what reuse avoids. The commitment ties
  the key part to its message instead.
- **An asynchronous variant.** Left for a later version; the asynchronous
  clients have none.
- **AES-GCM-SIV or XChaCha20** for the payload: not in OpenSSL's every
  version the library supports, or not FIPS. The suite field leaves room.

## Consequences

- A program encrypts fields and files with three calls and no
  cryptographic choice of its own, and rotates the KMS key by rewrapping
  the key part only.
- The format is a promise: version 1 is read by every later version.
- `ErrorKind::ALL` has 15 kinds; a binding loads an older C library still
  (the envelope's functions are missing there, and only they fail).
