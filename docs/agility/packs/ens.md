# The policy for the ENS (Spain)

[`ens.yaml`](ens.yaml): the algorithms and parameters the CCN authorises for
the *Esquema Nacional de Seguridad*.

> **A starting point, not an audit.** Passing it is not complying with the ENS.
> See [what it does not cover](#what-it-does-not-cover).

> **The guide was not read whole.** The site of the CCN refused to be read by
> the tool this pack was written with. What comes from the guide comes from
> passages of its text that a search engine shows; the table of rules says
> which. It refused again on 2026-12-26, and nothing here has changed since
> 2026-12-22. Read the guide before relying on the file.

**Written against**

- [Real Decreto 311/2022](https://www.boe.es/buscar/act.php?id=BOE-A-2022-7191),
  of 3 May, annex II. Read at the BOE on 2026-12-22.
- Guide [CCN-STIC 807](https://www.ccn-cert.cni.es/es/800-guia-esquema-nacional-de-seguridad/513-ccn-stic-807-criptologia-de-empleo-en-el-ens/file.html),
  *Criptologia de empleo en el Esquema Nacional de Seguridad*, edition of
  November 2026, [announced on 14 December 2026](https://www.sitg-consulting.com/post/saudi-ncs2-hybrid-pqc-nzism-2035-bank-of-canada-ncsc-bsi).
  It is still the guide that applies.
- Where the new edition was not seen, summaries of the one of May 2022:
  [GRCreal](https://grcreal.com/guias-ccn-cert/ccn-stic-807) and
  [Inza](https://inza.blog/2025/09/01/robustez-de-las-claves-asimetricas-recomendadas-por-el-ccn/).

## What the decree asks for

The decree names no algorithm. It asks for "algoritmos y parametros
autorizados por el CCN", and the guide says which:

| Measure | Where it asks for them |
|---|---|
| op.exp.10, protection of keys | Reinforcement R1: categories MEDIA and ALTA |
| mp.com.2, confidentiality of communications | R1: MEDIA and ALTA |
| mp.com.3, integrity and authenticity of communications | R2: levels MEDIO and ALTO |
| mp.si.2, media | Levels MEDIO and ALTO; backups, R2, ALTO |
| mp.info.3, electronic signature | R2, or a national or European scheme: levels MEDIO and ALTO |

**Not checked**: whether R1 of mp.com.2 is asked for by the category of the system,
as this table says, or by a level (MEDIO, ALTO), as the measures below it. No rule of
the pack depends on it.

So in category BASICA this pack asks for more than op.exp.10 does.

## Recommended and Legacy

The guide marks each mechanism *Recomendado* (R) or *Heredado*, Legacy (L).
**The edition of November 2026 changed what they mean**: it calls Recommended
only what resists a quantum computer. RSA and elliptic curves, Recommended in
May 2022, are Legacy now.

- Legacy is authorised; Recommended is advised.
- In systems of category ALTA, Legacy public-key mechanisms are authorised only
  **until 31 December 2027** (section 6 of the guide).

So the pack **reports** a new RSA or elliptic curve pair and does not refuse it.
Nothing reads a date. For category ALTA, from 1 January 2028, change
`legacy-public-key` and `legacy-signatures` from `warn` to `deny`, and take
the recipe `ens-signing-pair-legacy` out, which the policy would then refuse.

## The recipes

| Recipe | Key | Cryptoperiod |
|---|---|---|
| `ens-data-key` | AES 256, encrypts data | 365 days, **yours to set** |
| `ens-wrapping-key` | AES 256, wraps keys | 365 days, **yours to set** |
| `ens-signing-pair` | ML-DSA-65, signs: Recommended; KMIP 3.0 | 365 days, **yours to set** |
| `ens-signing-pair-legacy` | RSA 3072, signs: Legacy, made and reported | 365 days, **yours to set** |

The decree gives no cryptoperiod, and none was seen in the guide: 365 days is
this pack's.

## The rules

"Seen" is seen in a passage of the edition of November 2026. "No" is not seen
there, or only in a summary of the edition of May 2022.

| Rule | What it does | Source | Checked |
|---|---|---|---|
| `say-the-algorithm` | A new key names its algorithm | None: the other rules need it | - |
| `say-the-length` | A new symmetric key names its length | None: as above | - |
| `say-the-modulus` | A new RSA or DH pair names its length | None: as above | - |
| `symmetric-algorithms` | AES, ChaCha20-Poly1305 and HMAC with SHA-2 only | Guide, sections 3.2 and 3.8, and the MAC | Seen; that 3DES is out follows from the list, and refusing HMAC with SHA-1 (Legacy in May 2022) is the pack's choice |
| `key-pair-algorithms` | RSA, DH, elliptic curves; ML-KEM-768 and 1024; ML-DSA-65 and 87; SLH-DSA of 192 and 256 bits | Guide, section 3 | Seen; that ML-KEM-512, ML-DSA-44, SLH-DSA of 128 bits and DSA are out was not |
| `legacy-public-key` | Reports a new classical pair | Guide, definition of R, and section 6 | Seen |
| `modulus-3072` | Refuses RSA and DH under 3072 | Guide, encryption with RSA and Diffie-Hellman groups | Seen |
| `ec-256` | Refuses curves under 256 | Guide, May 2022 | No |
| `curves-256` | The same, by the curve's name. That a curve passes does not mean the guide authorises it | As `ec-256`; the names are the pack's | No |
| `hashes` | A *Sign*, a *Hash* or a *MAC* names SHA-2 or SHA-3 | Guide, hash functions | Seen |
| `signature-algorithms` | The same, by the signature's name | As `hashes` | Seen |
| `legacy-hashes` | Reports a hash of under 128 bits of strength | Guide, hash functions; which they are, NIST SP 800-57 table 3 | Seen |
| `legacy-padding` | Reports RSA with PKCS #1 v1.5 | Guide, encryption with RSA | Seen; for signatures, two passages do not agree |
| `legacy-signatures` | Reports a classical signature, by its name | As `legacy-public-key` | Seen |
| `no-ecb` | Refuses *Encrypt* in ECB | Guide, section 3.2; the modes, May 2022 | No |
| `unauthenticated-modes` | Reports CBC, CTR, CFB and OFB | Guide, sections 3.2, 3.7.1 and 3.8 | Seen |

An elliptic curve pair that names neither its length nor its curve is reported by
`legacy-public-key` and passes: no rule can ask for one or the other.

Trust service providers have annex 1 of the guide, which lets them sign with
RSA of 1900 to 3000 bits until 31 December 2026: `modulus-3072` refuses those
pairs.

## What is yours to decide

- **The category of the system**, and with it whether Legacy is refused from
  2028.
- **The cryptoperiods.**
- **Whether to refuse what is only advised against** (Legacy) before you must.

## What it does not cover

The life of the keys, with their generation and archive apart from operation
(op.exp.10.1 to 10.3); products of the CPSTIC catalogue (op.pl.5); VPN and TLS
(mp.com); media and backups (mp.si); certificates and time stamps (mp.info.3,
mp.info.4); the age of keys not made by a recipe; people and procedures.

How to get the file and use it: [policies for standards](../packs.md).
