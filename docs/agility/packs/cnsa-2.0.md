# The policy for CNSA 2.0

[`cnsa-2.0.yaml`](cnsa-2.0.yaml): the quantum-resistant suite the NSA asks of
US National Security Systems (NSS).

> **A starting point, not a certification.** Passing it is not being CNSA 2.0
> compliant. See [what it does not cover](#what-it-does-not-cover).

> **It was not checked in the NSA's own text.** The sites of the NSA and of the
> Department of Defense refused to be read by the tool this pack was written
> with. Read the FAQ before relying on the file.

**Written against** *The Commercial National Security Algorithm Suite 2.0 and
Quantum Computing FAQ*, version 2.2, October 2026 (U/OO/6072712-26), at
[media.defense.gov](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF).
What it says was taken on 2026-12-22 from these pages, which agree on the
algorithms and the dates below:
[Brandefense](https://brandefense.io/pqc/compliance/cnsa-2-0/) and
[KavachQ](https://kavachq.in/guides/cnsa-2-0) (on version 2.2),
[Thought Kernel](https://thoughtkernel.com/cnsa-2/) (on version 2.1), and, for
the algorithms, [Wikipedia](https://en.wikipedia.org/wiki/Commercial_National_Security_Algorithm_Suite)
and the [Internet-Draft of its TLS profile](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-07.html)
(version 07, 6 December 2026, seen again on 2026-12-26).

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

For NSS, "unless otherwise noted" (CNSSP 15, as the FAQ gives it):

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
| `symmetric-algorithms` | AES, and HMAC with SHA-384 or SHA-512, only | FAQ v2.2, table of algorithms. HMAC is the pack's reading: the table, as quoted, names no MAC | Not in the NSA's text |
| `aes-256` | AES with 256 bits | FAQ v2.2, table of algorithms | Not in the NSA's text |
| `key-pair-algorithms` | ML-KEM-1024 and ML-DSA-87 only | FAQ v2.2, table of algorithms | Not in the NSA's text |
| `hashes` | A *Sign*, a *Hash* or a *MAC* names SHA-384 or SHA-512 | FAQ v2.2, table of algorithms | Not in the NSA's text |
| `classical-until-2031` | Reports using a classical public key | FAQ v2.2, timeline | Not in the NSA's text |
| `classical-signatures-until-2031` | The same, by the signature's name | FAQ v2.2, timeline | Not in the NSA's text |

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

TLS, IPsec and SSH, that of the connection to the KMS among them; validated
products (NIAP, FIPS 140, CSfC); hybrids; LMS and XMSS; the age of keys not
made by a recipe; people and procedures.

How to get the file and use it: [policies for standards](../packs.md).
