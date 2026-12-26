# The policy for PCI DSS

[`pci-dss.yaml`](pci-dss.yaml): what a KMS client can see of PCI DSS, which is
strong cryptography and part of key management.

> **A starting point, not an assessment.** Passing it is not complying with
> PCI DSS. [What it does not cover](#what-it-does-not-cover) is most of the
> standard.

**Written against** PCI DSS v4.0.1, *Requirements and Testing Procedures*, June
2024. No later version was found on 2026-12-26, in a search nor on
the PCI SSC's [page of the standard](https://www.pcisecuritystandards.org/standards/pci-dss/), which says "v4.x". It is v4.0 (March 2022) with
corrections; v4.0 was retired on 31 December 2024. It was read in
[a copy a university publishes](https://www.middlebury.edu/sites/default/files/2025-01/PCI-DSS-v4_0_1.pdf);
the official one is at the
[PCI SSC](https://www.pcisecuritystandards.org/document_library/).

## Why NIST is in it

PCI DSS names no algorithm. Appendix G defines strong cryptography as
"industry-tested and accepted algorithms along with key lengths that provide
a minimum of 112-bits of effective key strength", and lists examples of
references: NIST SP 800-57 Part 1, BSI TR-02102-1, ECRYPT-CSA, ISO/IEC 18033.
**This pack takes NIST: that is its choice, not a requirement.** The one place
where it shows is 3DES: with three keys it reaches 112 bits, but
[SP 800-131A](https://doi.org/10.6028/NIST.SP.800-131Ar2) disallows it to
encrypt after 2023, so the pack refuses new 3DES keys.

## The recipes

| Recipe | Key | Cryptoperiod | From |
|---|---|---|---|
| `pci-data-key` | AES 256, encrypts data | 365 days, **yours to set** | 3.7.1, 3.7.4 |
| `pci-wrapping-key` | AES 256, wraps keys | 365 days, **yours to set** | 3.6.1, 3.6.1.2, 3.7.4 |

Requirement 3.7.4 asks for "a defined cryptoperiod for each key type in use"
and for changing the keys at its end. It gives no number: the application
vendor or the key owner defines it, and the guidance sends to table 1 of
SP 800-57, which suggests up to two years for both. 365 days is this pack's.

## The rules

"Checked" is in the text of PCI DSS v4.0.1, and of SP 800-57 and SP 800-131A
where they are named.

| Rule | What it does | Source | Checked |
|---|---|---|---|
| `say-the-algorithm` | A new key names its algorithm | None: the other rules need it | - |
| `say-the-length` | A new symmetric key names its length | None: as above | - |
| `say-the-modulus` | A new RSA, DSA or DH pair names its length | None: as above | - |
| `symmetric-algorithms` | AES and HMAC only | Appendix G; the list, SP 800-57 section 4.2 and SP 800-131A tables 1 and 9 | Yes |
| `key-pair-algorithms` | RSA, DH, elliptic curves, ML-KEM, ML-DSA, SLH-DSA only; not DSA | Appendix G; the list, SP 800-57 table 2, FIPS 186-5 section 4 and FIPS 203 to 205 | Yes |
| `symmetric-112` | Refuses under 112 bits | Appendix G, 3.7.1 | Yes |
| `modulus-2048` | Refuses RSA, DSA and DH under 2048 | Appendix G; SP 800-57 table 2 | Yes |
| `ec-224` | Refuses elliptic curves under 224 | Appendix G; SP 800-57 table 2 | Yes |
| `curves-224` | The same, by the curve's name | As `ec-224`; the names are the pack's | Yes |
| `signature-hashes` | A new signature uses SHA-2 or SHA-3 | Appendix G; SP 800-57 table 3 | Yes |
| `signature-algorithms` | The same, by the signature's name | As `signature-hashes` | Yes |
| `symmetric-128-recommended` | Reports 112 to 127 bits | Appendix G, **a recommendation** | Yes |
| `modulus-3072-recommended` | Reports 2048 to 3071 | Appendix G, **a recommendation**; SP 800-57 table 2 | Yes |
| `ec-256-recommended` | Reports 224 to 255 | Appendix G, **a recommendation**; SP 800-57 table 2 | Yes |
| `curves-256-recommended` | The same, by the curve's name | As `ec-256-recommended`; the names are the pack's | Yes |
| `wrapping-keys-256` | A key that wraps keys has 256 bits | 3.6.1, 3.6.1.2: "at least as strong as the data-encrypting keys they protect" | Yes |

DSA is out, as in NIST's: [FIPS 186-5](https://doi.org/10.6028/NIST.FIPS.186-5) (February 2023,
section 4) approves it only to verify what was signed before. To bring in an old DSA
public key, put `DSA` back in the list of `key-pair-algorithms`.

An elliptic curve pair that names neither its length nor its curve passes: no rule
can ask for one or the other.

A rule sees one key at a time and cannot compare two, so `wrapping-keys-256`
asks for the most: if all your data keys have 128 bits, 128 is enough for PCI
DSS. A pair that wraps keys is not looked at: RSA 3072 has 128 bits of
strength, less than an AES-256 key.

## What is yours to decide

- **The cryptoperiods**, with the reasons written down (3.7.4).
- **The reference** for algorithms, if it is not NIST.
- **Which keys it applies to.** PCI DSS asks for this of keys that protect
  account data; the pack looks at every key the program makes. If yours have a
  name of their own, add `names: [cards-*]` to the rules.
- **When 128 bits stops being a recommendation** for you.

## What it does not cover

- Who has access to keys, and how many custodians (3.6.1, 3.6.1.3).
- Where keys are, and that wrapping keys are kept apart (3.6.1, 3.6.1.2,
  3.6.1.4).
- Secure distribution and storage (3.7.2, 3.7.3).
- Retiring and replacing compromised keys (3.7.5), split knowledge,
  substitution and acknowledgements (3.7.6 to 3.7.8).
- Documentation and the review every 12 months (12.3.3). The
  [inventory](../../agility.md#the-inventory) of the keys may help with it; it
  is not the inventory of cipher suites and protocols asked for.
- Keyed hashes of PAN (3.5.1.1), TLS (4.2.1), and all that is not
  cryptography.

How to get the file and use it: [policies for standards](../packs.md).
