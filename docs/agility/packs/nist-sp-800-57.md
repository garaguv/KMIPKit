# The policy for NIST SP 800-57

[`nist-sp-800-57.yaml`](nist-sp-800-57.yaml): the security strengths, the
single purpose of each key and the cryptoperiods of NIST SP 800-57 Part 1.

> **A starting point, not an audit.** Passing it is not complying with
> SP 800-57. See [what it does not cover](#what-it-does-not-cover).

**Written against**

- [SP 800-57 Part 1 Revision 5](https://doi.org/10.6028/NIST.SP.800-57pt1r5),
  May 2020, the version in force on 2026-12-26. The
  [draft of Revision 6](https://csrc.nist.gov/pubs/sp/800/57/pt1/r6/ipd)
  (December 2025) is not final, and is not used.
- [SP 800-131A Revision 2](https://doi.org/10.6028/NIST.SP.800-131Ar2), March
  2019, which SP 800-57 names for the approval status of each algorithm. In
  force on 2026-12-26; its [Revision 3](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd)
  is a draft of October 2024, and is not used.
- [FIPS 203, 204 and 205](https://csrc.nist.gov/News/2024/postquantum-cryptography-fips-approved),
  August 2024: ML-KEM, ML-DSA and SLH-DSA came after Revision 5.

## Strengths

Table 4 (section 5.6.3) says what may protect new data. Reading and verifying
old data is "legacy use", and the pack lets it pass.

| Strength | Through 2030 | From 2031 | The pack | RSA, DSA, DH | Curves |
|---|---|---|---|---|---|
| Under 112 bits | Disallowed | Disallowed | Refuses | Under 2048 | Under 224 |
| 112 | Acceptable | Disallowed | Reports | 2048 to 3071 | 224 to 255 |
| 128 or more | Acceptable | Acceptable | Lets pass | 3072 or more | 256 or more |

Nothing reads a date: before 2031, change the six `...-until-2030` rules from
`warn` to `deny`.

## The recipes

| Recipe | Key | Cryptoperiod | Suggested by table 1 |
|---|---|---|---|
| `nist-data-key` | AES 256, encrypts data | 365 days, **yours to set** | Up to 2 years; a day or a week for large volumes |
| `nist-wrapping-key` | AES 256, wraps keys | 365 days, **yours to set** | Up to 2 years |
| `nist-mac-key` | HMAC-SHA256, 256 bits | 365 days, **yours to set** | Up to 2 years |
| `nist-signing-pair` | RSA 3072, signs | 365 days, **yours to set** | 1 to 3 years, the private key |
| `nist-key-transport-pair` | RSA 3072, wraps keys | 365 days, **yours to set** | Up to 2 years the private key, 1 to 2 the public one |

The periods of table 1 are for protecting (the originator-usage period), and
section 5.3.6 calls them "rough order-of-magnitude guidelines". For reading, it
suggests up to three years more. 365 days is this pack's, at or under every
one of them.

## The rules

"Checked" is in the text of the documents above.

| Rule | What it does | Source | Checked |
|---|---|---|---|
| `say-the-algorithm` | A new key names its algorithm | None: the other rules need it | - |
| `say-the-length` | A new symmetric key names its length | None: as above | - |
| `say-the-modulus` | A new RSA, DSA or DH pair names its length | None: as above | - |
| `symmetric-algorithms` | AES and HMAC only; not 3DES | SP 800-57 section 4.2; SP 800-131A tables 1, 6 and 9 | Yes |
| `key-pair-algorithms` | RSA, DH, elliptic curves, ML-KEM, ML-DSA, SLH-DSA only; not DSA | SP 800-57 table 2; FIPS 186-5 section 4; FIPS 203 to 205 | Yes |
| `symmetric-112` | Refuses under 112 bits | SP 800-57 tables 2 and 4; SP 800-131A table 9 | Yes |
| `symmetric-112-until-2030` | Reports 112 to 127 | SP 800-57 table 4 | Yes |
| `modulus-2048` | Refuses under 2048 | SP 800-57 tables 2 and 4; SP 800-131A tables 2, 4 and 5 | Yes |
| `modulus-until-2030` | Reports 2048 to 3071 | SP 800-57 tables 2 and 4 | Yes |
| `ec-224` | Refuses under 224 | SP 800-57 tables 2 and 4; SP 800-131A table 2 | Yes |
| `ec-until-2030` | Reports 224 to 255 | SP 800-57 tables 2 and 4 | Yes |
| `curves-224` | `ec-224`, by the curve's name | As `ec-224`; the names are the pack's | Yes |
| `curves-until-2030` | `ec-until-2030`, by the curve's name | As `ec-until-2030`; the names are the pack's | Yes |
| `signature-hashes` | A new signature uses SHA-2 or SHA-3 | SP 800-57 table 3; SP 800-131A table 8 | Yes |
| `signature-algorithms` | The same, by the signature's name | As `signature-hashes` | Yes |
| `hashes-until-2030` | Reports a signature with a hash of 224 bits | SP 800-57 tables 3 and 4 | Yes |
| `signatures-until-2030` | The same, by the signature's name | As `hashes-until-2030` | Yes |
| `no-pkcs1-encryption` | Refuses RSA encryption with PKCS #1 v1.5 | SP 800-131A section 6, table 5 | Yes |
| `wrapping-keys-only-wrap` | A key that wraps does nothing else | SP 800-57 section 5.2 | Yes |
| `mac-keys-only-mac` | A key that authenticates does nothing else | SP 800-57 section 5.2 | Yes |
| `signing-keys-only-sign` | A key that signs does nothing else | SP 800-57 section 5.2 | Yes |

DSA is out although Revision 5 of SP 800-57 has it: [FIPS
186-5](https://doi.org/10.6028/NIST.FIPS.186-5) (February 2023, section 4) no longer approves it
to sign, only to verify what was signed before. The rule looks at keys that
are registered too: to bring in an old DSA public key, put `DSA` back in its
list.

**Not checked**, and said in the file: which curves SP 800-186 approves, so a
curve that passes for its size may not be a NIST one. X25519 and X448 are
refused because SP 800-57 does not name them.

An elliptic curve pair that names neither its length nor its curve passes: no rule
can ask for one or the other.

## What is yours to decide

- **Every cryptoperiod.** They depend on how much data, how exposed the key is
  and what it protects (sections 5.3.1 to 5.3.3).
- **When to stop at 112 bits**: any day before 2031. Data that must stay
  secret beyond 2030 needs 128 bits now (section 5.6.3).
- **Old 3DES keys**: to register one only to decrypt, take *Register* and
  *Import* out of `symmetric-algorithms`.

SP 800-57 is written for US federal agencies; anybody else may follow it, and
nobody else has to.

## What it does not cover

How keys are generated, and the strength of the random bit generator; storage,
backup, archive and destruction; validated modules (FIPS 140); how much data a
key has protected; the age of keys not made by a recipe; people, roles, audit
and recovery from a compromise. Parts 2 and 3 of SP 800-57 are not in it.

How to get the file and use it: [policies for standards](../packs.md).
