# Preparing an audit

For whoever has to show an auditor how a system with KMIPKit meets a standard.
Each table says what the text asks, what the library gives and what stays with
your organisation.

> **None of these texts certifies a library, and KMIPKit complies with none of
> them by itself.** They are about an organisation, a system or a
> product. What is here saves you looking for the evidence: it is no
> assessment and no legal advice.

In all of them KMIPKit is the same thing: a component of your system, the client that asks a KMS
for keys. It is no KMS, no HSM and no service, and no supplier with a contract is behind it.

Which texts were read, and which not:

| Text | Read |
|---|---|
| PCI DSS v4.0.1, with no later version found on 2026-12-26 | For the [pack of policies](../agility/packs/pci-dss.md), on 2026-12-22, in a copy a university publishes. The numbers here are the pack's |
| Implementing Regulation (EU) 2024/2690 (NIS2), annex, points 5, 6 and 9 | Yes, at [EUR-Lex](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj/eng), 2026-12-26 |
| Delegated Regulation (EU) 2024/1774 (DORA), article 7 | Yes, at [EUR-Lex](https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj/eng), 2026-12-26 |
| ISO/IEC 27001 and 27002:2022 | **No**: they are sold. Only the numbers and subjects of a few controls are used |
| Real Decreto 311/2022 (ENS), annex II | Yes, at the [BOE](https://www.boe.es/buscar/act.php?id=BOE-A-2022-7191) |
| Guide CCN-STIC 807 | **Not whole**, and not its edition of November 2026: [what the pack had of it](../agility/packs/ens.md) |
| Regulation (EU) 2024/2847 (Cyber Resilience Act) | Two pages of the Commission, and its guidance C(2026) 5252 of 27 July 2026 in a [transcription](https://cra.orcwg.org/official-guidance/), section on open source. Not the regulation |

FIPS 140 has [its own page](../fips.md), and so have the
[TLS settings for CNSA 2.0, the European ACM, the BSI and ANSSI](../tls-recipes.md).

## The evidence it can give you

| Evidence | What it shows | What it does not |
|---|---|---|
| [The log](../diagnostics.md#the-librarys-logs) and [the trace](../diagnostics.md#tracing-every-exchange) | Each connection, call and failure, without secrets. Off by default | Who did it: that is in the audit log of the KMS. They are not protected from changes |
| [Metrics and traces](../telemetry.md) | How many calls of each operation, how long, which fail and why | The same |
| The TLS details of a client ([configuration](../configuration.md)) | The version, the suite and the group of a connection | The signature; other connections of your system |
| [The inventory](../agility.md#the-inventory) | The keys of a KMS that the client may see, their state, and what your policies say of each | Keys anywhere else |
| The same, [as a CBOM](../agility.md#the-inventory) | Those keys, and [the certificates](../agility.md#the-certificates-in-the-cbom), in CycloneDX | The cryptography of your program |
| [The SBOM of each release](../releases.md#what-a-release-contains) | What is in the file you use, in CycloneDX | Your other components |
| [The provenance of each file](../releases.md#checking-a-download) | Which run of which workflow built it; [SLSA Build L2](supply-chain.md#slsa), by the project's own reading | That the code is right. npm and Go [are apart](supply-chain.md#slsa) |

## PCI DSS v4.0.1

| Requirement | What the library gives | What stays with you |
|---|---|---|
| 3.5.1.1, hashes of card numbers are keyed | [Blind indexes](../blind-index.md): HMAC-SHA-256 with a key of 256 bits that the KMS protects | Whether you need one at all; the management of that key |
| 3.6.1, 3.6.1.2, how keys are protected and in which form they are stored | [Envelope encryption](../envelope.md): next to the data there is only a data key wrapped by an AES key of the KMS. The rule `wrapping-keys-256` of the [pack](../agility/packs/pci-dss.md) | Where the KMS keeps its keys, and who has access (3.6.1.3) |
| 3.7.1, 3.7.4, 3.7.5, strong keys, cryptoperiods, replacement | [Policies](../agility.md) that refuse a weak key and give each a period; rotation; the [inventory](../agility.md#the-inventory) says which are due | The periods and their reasons; what is done with a compromised key |
| 3.7.2, 3.7.3, 3.7.6 to 3.7.8, distribution, storage, custodians | Nothing | All of it |
| 4.2.1, strong cryptography in transit | TLS 1.2 or later, with the server's certificate checked, by default ([configuration](../configuration.md)); [settings for a list of algorithms](../tls-recipes.md) | Your own networks; not turning the check off |
| 6.3.2, an inventory of the components of your software | The [SBOM](../releases.md#what-a-release-contains) of each release | The inventory, with the rest |
| 12.3.3, review of the cryptography in use | What TLS agreed on in a connection (`client.tls_details()`, [configuration](../configuration.md)); the inventory of keys as a CycloneDX CBOM ([how](../agility.md#the-inventory)) | The inventory of suites and protocols, and its review every 12 months |

## NIS2: Implementing Regulation (EU) 2024/2690

It binds the kinds of provider its article 1 names (cloud, DNS, managed services,
trust services and others). Point 9 of its annex is cryptography; 5 and 6 are suppliers, and
buying and developing systems.

| Point | What the library gives | What stays with you |
|---|---|---|
| 5.1 and 6.1, the security of what you take from suppliers | The answers of [this section](README.md), the SBOM and the provenance | The judgement, and the risk of [one maintainer and no contract](governance.md#who-maintains-it) |
| 9.1, a policy and procedures of cryptography | [Policies as files](../agility.md#what-a-policy-says), which can be signed, reviewed and kept in Git | Writing the policy, and approving it |
| 9.2 (a) and (b), strength, algorithms and protocols by the class of the asset, with cryptographic agility where appropriate | Rules by the name and the use of the key; [replacing an algorithm](../agility.md#another-algorithm-migration) without changing the program | The classification, and the algorithms you approve |
| 9.2 (c) (i), (v), (vii), (x), keys generated, changed, revoked, destroyed | *Create*, *Re-key*, *Revoke* and *Destroy* of KMIP ([operations](../rust/operations.md)); [rotation](../agility.md#rotating-a-key) | When, and who may |
| 9.2 (c) (ii), certificates of public keys | *Certify*; [which end soon, and their renewal](../certificates.md) | The authority |
| 9.2 (c) (iii), (iv), distribution and storage | Mutual TLS with the KMS; [what is erased from memory](../secrets.md) | The access rules of the KMS |
| 9.2 (c) (vi), (viii), (ix), compromised keys, recovery, backup | *Revoke* with the reason *Key Compromise*; [moving the keys to another server](../transfer.md) | The backup of the KMS and the procedure |
| 9.2 (c) (xi), logging and auditing | [Metrics and traces](../telemetry.md) and logs without secrets, of the client | The audit log of the KMS, which is the one that counts |
| 9.2 (c) (xii), dates of activation and deactivation | *Activation Date* and *Deactivation Date*, which your program gives to the key; `rotate_every` in a [policy](../agility/policy-format.md) | That the KMS enforces them: try it |
| 9.3, review of the policy | Policies with a version, and which one each key was made under ([how](../agility.md#which-policies-each-object-was-made-under)) | The review |

## DORA: Delegated Regulation (EU) 2024/1774, article 7

It binds financial entities. Article 6 asks for the policy of encryption that this one
is part of.

| Paragraph | What the library gives | What stays with you |
|---|---|---|
| 1, keys managed through their whole life | The operations of KMIP and [rotation](../agility.md#rotating-a-key) | The policy |
| 2, controls against loss, misuse and exposure | A key used for its data need not leave the KMS; [envelope encryption](../envelope.md); policies that refuse a request before it leaves | The KMS, its access rules and its backup |
| 3, replacing keys lost, compromised or damaged | [Replacing a key](../agility.md#replacing-a-key) and [encrypting again](../agility.md#re-encrypting-what-the-old-key-encrypted) what it protected | The method, tried before it is needed |
| 4, a register of certificates and of the devices that store them | `kmipkit certificate expiring`, and the [certificates in the CBOM](../agility.md#the-certificates-in-the-cbom): those of one KMS | The register: other certificates, and the devices |
| 5, certificates renewed in time | [A warning before the end, and the renewal](../certificates.md) | Running it, and installing the new one |

## ISO/IEC 27001

It certifies the management system of an organisation. Its controls are explained in ISO/IEC 27002:2022.
The texts were not read, so there is no line by line here: for control 8.24, use of
cryptography, compare it yourself with the two tables above, which are about the same
matters. What a reviewer usually wants to see:

| Evidence | What the library gives | What stays with you |
|---|---|---|
| 5.19 to 5.21, suppliers and what they supply | The answers of [this section](README.md), the SBOM and the provenance | The assessment of the supplier |
| 8.24, rules on the use of cryptography, applied | [Policies](../agility.md), and the [ready ones for some standards](../agility/packs.md) | Your rules |
| 8.24, the life of the keys | The [inventory](../agility.md#the-inventory): each key, its state, its policy, whether it is due | The rest of the keys, outside the KMS |

## ENS (Spain): Real Decreto 311/2022, annex II

| Measure | What the library gives | What stays with you |
|---|---|---|
| op.exp.10, protection of cryptographic keys | The [ENS pack](../agility/packs/ens.md); keys that stay in the KMS | The KMS, and the procedures of the life of the keys |
| mp.com.2, mp.com.3, protected communications | Mutual TLS; [suites, groups and signatures can be set](../tls-recipes.md), and [revocation lists given](../tls-recipes.md#revoked-certificates) | The algorithms that CCN-STIC 807 authorises for your category: read the guide |
| mp.si.2, encrypted media | [Envelope encryption](../envelope.md) of files | Which media; the category |
| mp.info.3, electronic signature | [Signing with a key of the KMS](../platform-keys.md) | The certificate, the format, and whether the signature has to be qualified |
| op.pl.5, certified components (categories MEDIA and ALTA) | **Nothing**: KMIPKit is not in the CPSTIC catalogue and has no certification | Whether your system needs one here, and which |

## The Cyber Resilience Act

This is not legal advice. Have a lawyer confirm what matters to you.

What the Commission's pages and its guidance say, read on 2026-12-26 (the numbers are paragraphs
of the guidance):

- Manufacturers of products with digital elements report exploited vulnerabilities
  and severe incidents since 11 September 2026; the stewards of open-source
  software, from 11 December 2027
  ([reporting](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting)).
- Free and open-source software is covered when it is made available on the market, in a commercial
  activity; one that its maker does not monetise is not considered commercial (42, 43). A steward is a legal
  person (70, 71; [open source](https://digital-strategy.ec.europa.eu/en/policies/cra-open-source)).
- Charging for the software makes one its manufacturer (51), and so do donations that work as a
  price (62). Plain donations do not (61).
- A manufacturer that puts free software in its product answers for that product, and owes due diligence on the
  component (88, on article 13(5)).

**What this project understands of itself**, as it is today: it is neither a manufacturer nor a steward under the
regulation, and so it gives no declaration of conformity and no CE marking. The reasons:

- Software under the Apache License 2.0, published by an individual, at no charge
  ([governance](governance.md#who-maintains-it), [licensing](licensing.md)).
- With no support contract, paid version or company behind it
  ([support](governance.md#support)).

Nobody outside the project has confirmed that reading. It would have to be looked at again if the project charged for
anything, or if a company or a foundation took it over.

If you put it in a product of yours, the due diligence is yours. These are what your own file may ask for:

| Asked | Where |
|---|---|
| The components | The [SBOM](supply-chain.md) of each release, in CycloneDX |
| Where the files come from | Checksums and a provenance attestation of each ([how to check](../releases.md#checking-a-download)) |
| How a vulnerability is reported, and which versions get fixes | [`SECURITY.md`](../../SECURITY.md). It promises no time of answer |
| What is known to be missing | [Known gaps](security.md#known-gaps) |
