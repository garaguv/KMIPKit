# The policy for CNSA 2.0

[`cnsa-2.0.yaml`](cnsa-2.0.yaml): the quantum-resistant suite the NSA asks of
US National Security Systems (NSS).

> **A starting point, not a certification.** Passing it is not being CNSA 2.0
> compliant. See [what it does not cover](#what-it-does-not-cover).

> **The FAQ of the NSA was not read, and which edition is in force was not confirmed.** The sites of the
> NSA and of the Department of Defense refuse automated reading. The algorithms were checked in two other texts
> of the NSA; the dates were not. Read the FAQ before relying on the file.

**Checked on 2026-12-26 against**, for the algorithms, two Internet-Drafts by the NSA's Center for Cybersecurity
Standards. They are drafts, not standards of the IETF:

- [the profile for certificates](https://www.ietf.org/archive/id/draft-jenkins-cnsa2-pkix-profile-08.txt),
  version 08, 2 December 2026, whose list of the suite is ML-DSA-87, ML-KEM-1024, SHA-384 (or SHA-512),
  AES-256 and LMS/XMSS;
- [the profile for TLS](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-07.html),
  version 07, 6 December 2026.

**The FAQ**, *The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ*, is at
[media.defense.gov](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF).
The edition is in doubt:

- the two drafts of the NSA cite the one of **December 2024** (2.1, say other pages);
- [Brandefense](https://brandefense.io/pqc/compliance/cnsa-2-0/) and [KavachQ](https://kavachq.in/guides/cnsa-2-0)
  cite a **version 2.2, October 2026**. Nothing of the NSA that says so was found.

The dates below are as those two pages give them. If the FAQ you read says another thing, it is right and the pack is not.

## The suite

| For | Algorithm | In the pack |
|---|---|---|
| Encryption | AES with 256-bit keys | Yes |
| Establishing keys | ML-KEM-1024 | Yes, KMIP 3.0 |
| Signatures | ML-DSA-87 | Yes, KMIP 3.0 |
| Hashes | SHA-384 or SHA-512 | Yes |
| Signing software and firmware | LMS or XMSS (ML-DSA-87 too) | Only ML-DSA-87: KMIP has no name for LMS, and does not say the parameters of XMSS |
| Hashes inside hardware | SHA3-384 or SHA3-512 | No: a KMS client does not do it |

Larger RSA or elliptic curve keys do not take their place. SLH-DSA,
HashML-DSA and the smaller ML-KEM and ML-DSA are not in the suite.

## The timeline

For NSS, "unless otherwise noted" (CNSSP 15, as those two pages say the FAQ gives it):

| Date | What |
|---|---|
| 1 January 2027 | New acquisitions are CNSA 2.0 compliant |
| 31 December 2030 | What cannot support CNSA 2.0 is phased out |
| 31 December 2031 | CNSA 2.0 is mandatory |

**The pack is the end of that road**: no new key outside the suite, from the
first day. Using the classical keys you have is reported, not refused. Nothing
reads a date, so to go step by step:

- put the guard in Warn, and see what would be refused; or
- take the algorithms you still need into `allow` of `key-pair-algorithms`,
  and add a `warn` for them; and
- by the end of 2031, make `classical-until-2031` and
  `classical-signatures-until-2031` a `deny`.

## The recipes

| Recipe | Key | Cryptoperiod |
|---|---|---|
| `cnsa-data-key` | AES 256, encrypts data | 365 days, **yours to set** |
| `cnsa-wrapping-key` | AES 256, wraps keys | 365 days, **yours to set** |
| `cnsa-signing-pair` | ML-DSA-87, signs; KMIP 3.0 | 365 days, **yours to set** |
| `cnsa-key-establishment-pair` | ML-KEM-1024; KMIP 3.0 | 365 days, **yours to set** |

No source was found that says CNSA 2.0 gives any cryptoperiod: 365 days is
this pack's. [Post-quantum keys](../../post-quantum.md) says what servers can
make them.

## The rules

| Rule | What it does | Source | Checked |
|---|---|---|---|
| `say-the-algorithm` | A new key names its algorithm | None: the other rules need it | - |
| `say-the-length` | A new symmetric key names its length | None: as above | - |
| `symmetric-algorithms` | AES, and HMAC with SHA-384 or SHA-512, only | The suite. HMAC is the pack's reading: the list names no MAC | In the profile for certificates, but for HMAC |
| `aes-256` | AES with 256 bits | The suite | In the profile for certificates |
| `key-pair-algorithms` | ML-KEM-1024 and ML-DSA-87 only | The suite | In the profile for certificates |
| `hashes` | A *Sign*, a *Hash* or a *MAC* names SHA-384 or SHA-512 | The suite | In the profile for certificates |
| `classical-until-2031` | Reports using a classical public key | The timeline of the FAQ | **No** |
| `classical-signatures-until-2031` | The same, by the signature's name | The timeline of the FAQ | **No** |

The length of an HMAC key is not looked at, however short: no source was found
that gives one for CNSA 2.0. If you make them, add a rule with yours.

`key-pair-algorithms` also refuses registering somebody else's classical public
key. To verify old signatures with one, take *Register* and *Import* out of it.

## What is yours to decide

- **Whether it applies to you at all**: it is asked of NSS. Others follow it by
  choice.
- **How to go through the timeline**, and any waiver.
- **The cryptoperiods.**

## What it does not cover

TLS, IPsec and SSH. For the connection to the KMS there are
[settings, tried](../../tls-recipes.md). Nor does it cover validated
products (NIAP, FIPS 140, CSfC); hybrids; LMS and XMSS; the age of keys not
made by a recipe; people and procedures.

How to get the file and use it: [policies for standards](../packs.md).
