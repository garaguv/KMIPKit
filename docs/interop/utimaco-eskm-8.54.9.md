# Utimaco ESKM 8.54.9

| | |
|---|---|
| Server | Utimaco Enterprise Secure Key Manager 8.54.9, the virtual appliance, mutual TLS. First measured as 8.50.0, on 2026-12-11. |
| When | 2026-12-23, with what KMIPKit 1.3.0 adds, and 2026-12-24, with its integrations. First on 2026-12-12. |
| KMIP versions | 2.0, 2.1 and 3.0 |
| Transports and encodings | TTLV over TLS. The server offers no KMIP over HTTPS, JSON or XML. |
| Checks | 629 in each of the three configurations: 1887 |
| Pass | 1252, all with the library as it is by default |
| Do not pass | 635, of which 111 are not in that version of KMIP. Most are algorithms and operations the server does not offer and refuses cleanly; the rest are the discrepancies below. |
| Of what the vendor documents | 184 of 206 pass with every check (KMIP 2.0 and 2.1). The other 22, in 11 rows, each have a reason. |
| Defects of the library found | One by the runs, on 2026-12-16, with the C++ program: in KMIP 3.0 a link to another object was sent as an Identifier, not as a Reference. Fixed the same day. Reading KMIP 3.0 for it found one, fixed in commit `2d7803f`: `retire` sent *Revoke* in 3.0, which always marks the object Compromised. |

Below the tables: [the differences](#the-differences), each with whose it is,
what does not pass of what the vendor documents and why, what changed from
8.50.0; and [every check](#every-check). What the vendor's User Guide claims
is transcribed in [its claims](../../verifications/vendors/utimaco/claims/utimaco-eskm-8.54.9.claims).

What this says about the library:

- It is the first real server that speaks KMIP 3.0 to the library. The runs
  of 2026-12-12 needed no change of the library, and that of 2026-12-16 one
  (the links of 3.0).
- The server needs one setting, `UnreadableAttributes::Keep`, and only in
  2.0 and 2.1. [Its profile](#its-profile) is built into the
  library.
- Things a program should know before it trusts this server with them:
  *Certify* takes a PKCS#10 request, not a public key with attributes;
  *Create Split Key* splits an existing key and makes none; *Get Usage
  Allocation* needs the key Active; an *Object Group* has to exist on the
  server; a digest given to *Sign* is hashed again
  ([E5](#e5-sign-with-digested-data-hashes-again)); and RSASSA-PSS is signed
  with a salt of its own ([E29](#e29-the-salt-of-rsassa-pss-is-always-the-longest)).
  A key made with *Import* cannot be revoked or destroyed
  ([E7](#e7-import-does-not-keep-the-identifier)). The server chooses an IV
  only if the request asks for a *Random IV*.
- Crypto-agility works: the recipes, the rules, the mark in the keys,
  rotation, migration and two signatures pass in the three versions.
  Encrypting data again inside the server passes in 2.0 and 2.1; in 3.0 the
  server returns the plaintext it is asked to keep
  ([E26](#e26-ephemeral-is-not-followed-in-kmip-30)), and the library says so
  as an error. Do not count on the server to rotate keys on its own
  ([E27](#e27-rotate-automatic-did-not-rotate-a-key)) or to enforce
  *Constraints* ([E28](#e28-constraints-are-accepted-and-not-enforced)).
- *Deactivate*, *Obliterate* and the users, groups and credentials of 3.0
  were refused to the user of the run (*Permission Denied*), so they are not
  measured. Over 3.0, `client.retire()` and `kmipkit key revoke` send
  *Deactivate* and need that permission: with this server, use them over KMIP
  2.1 (`--kmip-version 2.1`), where they deactivate a key with *Revoke*. A program
  can stay in 3.0 and send *Revoke* itself: with a reason that is not a compromise
  this server leaves the key *Deactivated* ([the check](#check-1-revoke)), though 3.0
  §6.1.51 lets another make it *Compromised*.
- What is new in KMIPKit 1.3.0 was tried on 2026-12-23, by hand in Rust,
  Python and Go and with `kmipkit`, over KMIP 2.1 and 3.0:

  | | |
  |---|---|
  | Secrets as settings (`kmip@...`), `kmipkit run`; data keys kept for a time; the blind index; files of 1100 MiB | Work |
  | [JWT](../jwt.md) and [platform keys](../platform-keys.md) | RSA with PKCS#1 v1.5 (RS256, RS384, RS512) and registered EC pairs (ES256, ES384, ES512), X.509 requests and certificates, and decrypting with RSA-OAEP work. No RSASSA-PSS ([E29](#e29-the-salt-of-rsassa-pss-is-always-the-longest)), no signature of a digest ([E5](#e5-sign-with-digested-data-hashes-again)), no Ed25519 (`NOT_FIPS_APPROVED`). So a TLS server needs an EC key: RSA in TLS 1.3 is PSS |
  | [PKCS#11](../pkcs11.md) | The mechanisms that hash (`CKM_SHA256_RSA_PKCS`, `CKM_ECDSA_SHA256`...), AES CBC and GCM, `ssh-keygen -D`, and Java's `KeyStore` and `jarsigner`, with RSA and EC. Not those that are given a digest, so not the agent of SSH |
  | [Certificates](../certificates.md) | The list. The renewal, with the PKCS#10 request sent again (`--request`), for the same key or another: the new one takes the name and is linked to the old one |
  | [Keys for a cloud](../byok.md) | No: it refuses to wrap with an RSA key ([E4](#e4-rsa-key-wrapping-is-always-pkcs1-v15)). Over 3.0 the objects made to try are left on the server, and the error says which |
  | [Moving keys](../transfer.md#what-each-server-does) | Works as the source and as the target, with `--check-use` |
  | [The packs of policies](../agility/packs.md) | The recipes of AES, HMAC and RSA make their keys, and what a pack forbids is refused before it is sent. Those of EC, ML-DSA and ML-KEM are refused by the server ([E6](#e6-no-ec-key-pair-can-be-created), [E11](#e11-create-key-pair-of-a-post-quantum-algorithm-asks-for-a-cryptographic-length)). `policy check` says *unknown* of all: the server does not say which product it is |

- The integrations of KMIPKit 1.3.0, the files as they are released, were tried on 2026-12-24 over
  KMIP 3.0 and 2.1, without a profile:

  | | |
  |---|---|
  | [Terraform](../terraform.md#build-and-test-it), with OpenTofu 1.13.13 | Works. To destroy or replace, `kmip_version = "2.1"` ([E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied)). No EC pairs ([E6](#e6-no-ec-key-pair-can-be-created)). A second change of a name leaves the old one ([E30](#e30-modify-attribute-of-a-name-may-leave-the-old-one)) |
  | [Kubernetes](../kubernetes.md#build-and-test-it) | The operator, run without a cluster against the API server alone, works; for `deletionPolicy: Destroy`, `kmipVersion: "2.1"`. The CSI provider, called as the driver does, gives the files. Not tried: the files mounted in a pod, their rotation there, the driver's own Secret |
  | [PKCS#11](../pkcs11.md#how-it-is-tested) in `pkcs11-tool`, OpenSSL and nginx | Signatures and AES work, and TLS 1.2 and 1.3 with a registered EC key. With an RSA key TLS fails ([E29](#e29-the-salt-of-rsassa-pss-is-always-the-longest)), but for [TLS 1.2 without PSS](../pkcs11.md#nginx). No token with a PIN was tried |

- What is new in KMIPKit 1.2.0 works, tried on 2026-12-22. The four checks of
  envelope encryption (*Envelope: ...*) are new and pass in the three
  versions; no other row changed. By hand, over KMIP 3.0: `kmipkit
  rewrap-all` of 150 files, interrupted and resumed; the inventory as text, JSON, CSV and CBOM; the envelope and the metrics and
  traces in the seven languages; the encrypted columns of a database, with the
  KMS key changed, in Java, C#, Python and Go. Not the post-quantum examples:
  the server does not have the algorithms
  ([E11](#e11-create-key-pair-of-a-post-quantum-algorithm-asks-for-a-cryptographic-length)).
  Of the 91 runs of examples of crypto-agility, 84 end well; the other seven
  are one example in each language: its key is migrated and its data
  encrypted again, and then its second signature needs an Ed25519 key, an
  algorithm the server does not have either. The examples cannot destroy
  their keys over 3.0, as that starts with *Deactivate*
  ([E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied)).
- The differences have not been reported to the vendor.

The same verification written in C, Java, C#, C++, Python and Go gave the same
outcome for every check on 2026-12-22. That of 2026-12-23 was run in Rust and
Python, with the same outcome in both.

## Against what the server documents

The vendor's guide documents 106 rows of the report as supported in KMIP
2.0 and 2.1: 206 claims, of which 184 pass with every check. The report of
8.50.0 had 143 of 198; the difference is checks that asked for more than
KMIP does, now corrected, a group of objects created on the appliance, and
new checks. The 11 rows that are not all green, with whose each is, are in
the
[analysis](#against-what-the-server-documents):
seven are the server doing otherwise than its guide and KMIP say, two
depend on EC key pairs, which it does not create, and two were not measured (a password credential, IPv6). None is a defect
of the library.

How the appliance was set for the run: a Local CA chosen in the KMIP server
settings for *Certify* and *Re-certify*; every KMIP permission of the
user's group turned on, toward the default group of objects and toward
`kmipkit-interop-group`, a group of objects created for the checks of
*Object Group*.

## Its profile

`profiles::utimaco_eskm("8.54.9")` (and `"8.50.0"`), and its equivalent in every language
(the profile found by `"utimaco_eskm"` or `"Utimaco ESKM"`), from
[`profiles/utimaco-eskm/profile.yaml`](../../profiles/utimaco-eskm/profile.yaml).
[`kmipkit-probe`](../probe.md) wrote it, over TTLV on TLS in KMIP 2.0, 2.1
and 3.0, and measured the same on both versions. It has one setting:

| Setting | Value | Why |
|---|---|---|
| `unreadable_attributes` | `keep` | The server's answer to *Get Attributes* has *Object Class*, an attribute of KMIP 3.0, also in 2.0 and 2.1 (E2 of the [discrepancies](#the-differences)). The response is read without it, and it is kept in `unread_attributes`. |

The server does not say its name or its version in its answer to *Query*
(only the vendor identification `Utimaco Inc.`), so the profile has no
`identifies`: `detect` cannot suggest it, and a program names it.

## What KMIPKit does against it, table by table

The summary and the tables of the last run. The column *Comment* says,
for each row that does not pass: whose it is (the server, KMIPKit, the
verification, or neither, when KMIP allows both) and the difference that
explains it, below; "Refused by the server" when the server only refused
what it does not offer; "Passes with the server's profile" when it passes
only with the settings of [its profile](#its-profile). Each comment links to
what explains it, and [every check](#every-check), at the end, has what was
sent and what came back.

<!-- The tables below are copied from the report by `cargo xtask server-pages`. -->

## Summary

A *check* is one thing tried in one configuration (KMIP version, transport and encoding). Its outcome is one of: **pass** (the server did it and the result was verified, with KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not pass that way, and passed with KMIPKit's options to adapt to a server turned on); **server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit could not write the request or read the response); **wrong result** (everything was exchanged, and the result is not what it must be); **not in this version** (KMIPKit says the request does not exist in that KMIP version, so nothing was sent); **transport error**.

Every check is tried **the standard way** first. If it does not pass, it is tried again, from the start, **the flexible way**: `EnumerationNames::Hexadecimal` (enumeration values written as numbers in JSON and XML, the other form the KMIP Profiles define), `MaskNames::Number` (masks written as their numbers instead of the names of their bits, the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read without the attributes that are not as KMIP defines them, which are kept apart). Passing either way counts as compatible, and the outcome says which; a check fails only if both ways fail, and then the outcome shown is that of the flexible way, the furthest the check got, with the standard way's failure as a note ("the standard way: ...") when it was another.

| Configuration | Checks | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Not in this version | Transport error |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2.0 TTLV/TLS | 629 | 405 | 0 | 139 | 3 | 15 | 65 | 2 |
| 2.1 TTLV/TLS | 629 | 427 | 0 | 139 | 3 | 21 | 37 | 2 |
| 3.0 TTLV/TLS | 629 | 420 | 0 | 167 | 3 | 28 | 9 | 2 |
| **Total** | 1887 | 1252 | 0 | 445 | 9 | 64 | 111 | 6 |

A check that is the evidence for two tables (for example, *Query Server Information* for the operation *Query* and for the base object *Server Information*) is counted in both.

**Objects the verification could not destroy:** c9b1af14-ba64-46ef-a778-b9597b0c0d9d, 478fdaa7-16d7-4dd3-b993-e9986188d564, af83d6e3-0ea2-4969-ba84-a45266aaa84c, adf8b802-b91c-4e79-81d5-c52eac7e879b, fb96af4c-dff1-416d-9c1e-7178e7ae3cf0, d67b5a7f-4d20-43d9-ba43-f81969667acf

### How to read the tables

- **Claimed**: what the server's documentation says. ✅ supported, ❌ not implemented, N/A not defined in that KMIP version, — not mentioned. An empty cell: the documentation that was transcribed does not cover that KMIP version or that table, and nothing is compared.
- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did not; N/A KMIPKit does not send it in that version because the standard does not define it there; · nothing was tried. When the transports disagree the cell lists them.
- **Passed**: checks passed / checks run for that version, over every transport; in brackets, how many of them only the flexible way.
- **≠**: what was measured is not what is claimed (or works without being documented). Every ≠, 🔧 and ⚠️ is explained in the detail list at the end.

## 1. Operations by KMIP version

Claims from: User Guide, table 165 (operations by the KMIP version that brings them).

| Operation | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Activate | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Add Attribute | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Adjust Attribute | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-1-adjust-attribute)) |
| Archive | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Cancel | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Certify | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 | ≠ | Refused by the server ([checks](#check-1-certify)) |
| Check | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Create | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Create Credential | — | — |  | N/A | N/A | ❌ | – | – | 0/5 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| Create Group | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| Create Key Pair | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Create Split Key | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 1/5 | 1/5 | 1/5 | ≠ | Refused by the server ([checks](#check-1-create-split-key)) |
| Create User | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| Deactivate | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| Decapsulate | — | — |  | N/A | N/A | ❌ | – | – | 0/2 |  | The server: [E11](#e11-create-key-pair-of-a-post-quantum-algorithm-asks-for-a-cryptographic-length) Create Key Pair of a post-quantum algorithm asks for a Cryptographic Length |
| Decrypt | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Delegated Login | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-1-delegated-login)) |
| Delete Attribute | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 | ≠ | Refused by the server ([checks](#check-1-delete-attribute)) |
| Derive Key | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Destroy | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Discover Versions | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Encapsulate | — | — |  | N/A | N/A | ❌ | – | – | 0/2 |  | The server: [E11](#e11-create-key-pair-of-a-post-quantum-algorithm-asks-for-a-cryptographic-length) Create Key Pair of a post-quantum algorithm asks for a Cryptographic Length |
| Encrypt | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Export | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Get | ✅ | ✅ |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |  |
| Get Attribute List | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Get Attributes | ✅ | ✅ |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |  |
| Get Constraints | N/A | ✅ |  | N/A | ✅ | ✅ | – | 1/1 | 1/1 |  |  |
| Get Usage Allocation | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Hash | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Import | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 | ≠ | The server: [E7](#e7-import-does-not-keep-the-identifier) Import does not keep the identifier |
| Interop | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Join Split Key | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 2/4 | 2/4 | 2/4 | ≠ | Refused by the server ([checks](#check-1-join-split-key)) |
| Locate | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 26/29 | 30/33 | 28/31 | ≠ | The server: [E12](#e12-locate-by-usage-limits-also-finds-objects-without-it) Locate by Usage Limits also finds objects without it; The server's design: [E13](#e13-features-the-server-refuses-cleanly-in-a-check-of-something-else) Features the server refuses cleanly in a check of something else |
| Log | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Login | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Logout | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| MAC | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| MAC Verify | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Modify Attribute | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Notify | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Obliterate | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| Obtain Lease | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| PKCS#11 | N/A | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 | ≠ | Refused by the server ([checks](#check-1-pkcs11)) |
| Ping | N/A | ✅ |  | N/A | ✅ | ✅ | – | 1/1 | 1/1 |  |  |
| Poll | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Process | N/A | ✅ |  | N/A | ✅ | ✅ | – | 2/2 | 2/2 |  |  |
| Put | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Query | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 11/12 | 11/12 | 12/13 | ≠ | The server: [E1](#e1-extension-type-is-an-integer) Extension Type is an Integer |
| Query Asynchronous Requests | N/A | ✅ |  | N/A | ✅ | ✅ | – | 2/2 | 2/2 |  |  |
| RNG Retrieve | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| RNG Seed | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Re-Provision | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-1-re-provision)) |
| Re-certify | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Re-key | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Re-key Key Pair | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Recover | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Register | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Revoke | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Set Attribute | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Set Constraints | N/A | ✅ |  | N/A | ✅ | ✅ | – | 1/1 | 1/1 |  |  |
| Set Defaults | N/A | ✅ |  | N/A | ✅ | ✅ | – | 2/2 | 2/2 |  |  |
| Set Endpoint Role | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-1-set-endpoint-role)) |
| Sign | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Signature Verify | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Validate | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |

- **Certify**: Off by default: it needs a Local CA chosen in the KMIP server settings and the Certify permission of the group.
- **Create Split Key**: The guide does not say that only an existing key can be split.
- **Locate**: Returns 100 items by default (10 to 1000), at most 1000 (up to 10000).
- **Re-certify**: Off by default, as Certify.

## 2. Messages: batches and the Asynchronous Indicator

Claims from: User Guide: the KMIP log records each operation of a batch; Cancel, Poll, Query Asynchronous Requests and Process are documented.

| Feature | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Batch: several operations in one message | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Batch: ID Placeholder | — | — |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 1/1 | ≠ |  |
| Batch Error Continuation Option: Stop (and the default) | — | — |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 | ≠ |  |
| Batch Error Continuation Option: Continue | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Batch Error Continuation Option: Undo | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Asynchronous Indicator: Prohibited | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Asynchronous Indicator: Optional | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Asynchronous Indicator: Mandatory | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |

## 3. Connection: TLS and the network

Claims from: User Guide, the settings of the KMIP server (`kmip ssl protocol`).

| Connection | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| TLS 1.2 | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| TLS 1.3 | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | The server: [E14](#e14-tls-13-is-not-offered) TLS 1.3 is not offered |
| TLS 1.3 with X25519MLKEM768 | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | The server: [E14](#e14-tls-13-is-not-offered) TLS 1.3 is not offered |
| IPv6 | ✅ | ✅ |  | · | · | · | – | – | – |  |  |

- **TLS 1.2**: TLS 1.0 and 1.1 can be turned on too; KMIP allows neither, and KMIPKit offers neither.
- **TLS 1.3**: Not mentioned.

## 4. Managed objects

Claims from: User Guide, table 166.

| Managed object | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Certificate | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Certificate Request | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Symmetric Key | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Public Key | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Private Key | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Split Key | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Secret Data | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Opaque Object | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| PGP Key | N/A | N/A |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 | ≠ | Refused by the server ([checks](#check-4-pgp-key)) |
| User | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| Group | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| Password Credential | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| Device Credential | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| One Time Password Credential | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| Hashed Password Credential | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |

## 5. Base objects

Claims from: User Guide, authentication.

| Base object | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Attribute | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Credential | ✅ | ✅ |  | ⚠️ | ⚠️ | ⚠️ | 2/4 | 2/4 | 2/4 | ≠ | Refused by the server ([checks](#check-5-credential)) |
| Key Block | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Key Value | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Key Wrapping Data | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Key Wrapping Specification | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Server Information | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Extension Information | — | — |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 | ≠ | The server: [E1](#e1-extension-type-is-an-integer) Extension Type is an Integer |
| Data | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Data Length | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Signature Data | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| MAC Data | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Nonce | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Correlation Value | — | — |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 | ≠ |  |
| Init Indicator | — | — |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 | ≠ |  |
| Final Indicator | — | — |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 | ≠ |  |
| RNG Parameters | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Profile Information | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Validation Information | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Neither: [E15](#e15-query-validations-returns-no-validation-information) Query Validations returns no Validation Information |
| Capability Information | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| Authenticated Encryption Additional Data | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-5-authenticated-encryption-additional-data)) |
| Authenticated Encryption Tag | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |

- **Credential**: Username and Password, and Device. Query needs no authentication.

## 6. Transparent key structures

| Structure | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Symmetric Key |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| DSA Private Key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| DSA Public Key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| RSA Private Key |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| RSA Public Key |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| DH Private Key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| DH Public Key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| EC Private Key |  |  |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 |  | Refused by the server ([checks](#check-6-ec-private-key)) |
| EC Public Key |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 |  | Refused by the server ([checks](#check-6-ec-public-key)) |

## 7. Key format types

| Object: Key Format Type | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Symmetric Key: Raw |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Symmetric Key: Transparent Symmetric Key |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Symmetric Key: Opaque |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Secret Data: Raw |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Secret Data: Opaque |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| RSA Private Key: PKCS#1 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 2/3 | 2/3 | 2/3 |  | The server: [E8](#e8-the-default-format-of-get-is-the-format-of-register) The default format of Get is the format of Register |
| RSA Private Key: PKCS#8 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| RSA Private Key: Transparent RSA Private Key |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| RSA Public Key: PKCS#1 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 2/3 | 2/3 | 2/3 |  | The server: [E8](#e8-the-default-format-of-get-is-the-format-of-register) The default format of Get is the format of Register |
| RSA Public Key: PKCS#8 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| RSA Public Key: Transparent RSA Public Key |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| RSA Public Key: X.509 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| EC Private Key: Transparent EC Private Key |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  | The server: [E8](#e8-the-default-format-of-get-is-the-format-of-register) The default format of Get is the format of Register; The server: [E16](#e16-register-of-a-transparent-ec-private-key-is-refused) Register of a Transparent EC Private Key is refused |
| EC Private Key: PKCS#8 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| EC Private Key: ECPrivateKey |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 |  | Refused by the server ([checks](#check-7-ec-private-key-ecprivatekey)) |
| EC Public Key: Transparent EC Public Key |  |  |  | ⚠️ | ⚠️ | ⚠️ | 2/3 | 2/3 | 2/3 |  | The server: [E8](#e8-the-default-format-of-get-is-the-format-of-register) The default format of Get is the format of Register |
| EC Public Key: PKCS#8 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 |  | Refused by the server ([checks](#check-7-ec-public-key-pkcs8)) |
| EC Public Key: X.509 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| DSA Private Key: Transparent DSA Private Key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| DSA Public Key: Transparent DSA Public Key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Certificate: X.509 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 |  | Refused by the server ([checks](#check-7-certificate-x509)) |
| Certificate Request: PKCS#10 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Private Key: PKCS#12 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | The server's design: [E13](#e13-features-the-server-refuses-cleanly-in-a-check-of-something-else) Features the server refuses cleanly in a check of something else |
| ML-KEM Private Key: Seed Private Key |  |  |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server: [E11](#e11-create-key-pair-of-a-post-quantum-algorithm-asks-for-a-cryptographic-length) Create Key Pair of a post-quantum algorithm asks for a Cryptographic Length |
| Key Compression Type: EC Public Key Type Uncompressed |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Key Compression Type: EC Public Key Type X9.62 Compressed Prime |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | The server: [E17](#e17-get-ignores-key-compression-type-x962-compressed-prime) Get ignores Key Compression Type X9.62 Compressed Prime |

## 8. Algorithms: symmetric key generation (Create)

| Key | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| AES-128 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| AES-192 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| AES-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| AES-512 (for XTS) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-8-aes-512-for-xts)) |
| ChaCha20-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| ChaCha20-Poly1305-256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-8-chacha20-poly1305-256)) |
| HMAC-SHA1 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-8-hmac-sha1)) |
| HMAC-SHA224 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| HMAC-SHA256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| HMAC-SHA384 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| HMAC-SHA512 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| HMAC-SHA3-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| HMAC-SHA3-512 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| 3DES-168 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-8-3des-168)) |
| Camellia-256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-8-camellia-256)) |
| ARIA-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| SM4-128 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Twofish-256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-8-twofish-256)) |
| Secret Data (Create) |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |

## 9. Algorithms: key pairs (Create Key Pair)

| Key pair | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| RSA-1024 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-9-rsa-1024)) |
| RSA-2048 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| RSA-3072 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| RSA-4096 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| EC P-192 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-9-ec-p-192)) |
| EC P-224 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-9-ec-p-224)) |
| EC P-256 |  |  |  | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-9-ec-p-256)) |
| EC P-384 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-9-ec-p-384)) |
| EC P-521 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-9-ec-p-521)) |
| EC secp256k1 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-9-ec-secp256k1)) |
| EC brainpoolP256r1 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-9-ec-brainpoolp256r1)) |
| X25519 |  |  |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 |  | Refused by the server ([checks](#check-9-x25519)) |
| X448 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-9-x448)) |
| Ed25519 |  |  |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 |  | Refused by the server ([checks](#check-9-ed25519)) |
| Ed448 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-9-ed448)) |
| DSA-2048 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-9-dsa-2048)) |
| DH-2048 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-9-dh-2048)) |
| ML-KEM-768 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/2 |  | The server: [E11](#e11-create-key-pair-of-a-post-quantum-algorithm-asks-for-a-cryptographic-length) Create Key Pair of a post-quantum algorithm asks for a Cryptographic Length |
| ML-DSA-65 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/2 |  | The server: [E11](#e11-create-key-pair-of-a-post-quantum-algorithm-asks-for-a-cryptographic-length) Create Key Pair of a post-quantum algorithm asks for a Cryptographic Length |
| SLH-DSA-SHA2-128s |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/2 |  | The server: [E11](#e11-create-key-pair-of-a-post-quantum-algorithm-asks-for-a-cryptographic-length) Create Key Pair of a post-quantum algorithm asks for a Cryptographic Length |

## 10. Algorithms and modes: Encrypt and Decrypt

| Algorithm | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| AES-GCM |  |  |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |  |
| AES-CBC (PKCS#5 padding) |  |  |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |  |
| AES-CBC (no padding) |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| AES-ECB |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| AES-CTR |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| AES-CFB |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-10-aes-cfb)) |
| AES-OFB |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-10-aes-ofb)) |
| AES-CCM |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-10-aes-ccm)) |
| AES-XTS |  |  |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 |  | Refused by the server ([checks](#check-10-aes-xts)) |
| AES-GCM-SIV |  |  |  | · | · | · | – | – | – |  |  |
| AES Key Wrap (RFC 3394) as a mode of Encrypt |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-10-aes-key-wrap-rfc-3394-as-a-mode-of-encrypt)) |
| AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-10-aes-key-wrap-with-padding-rfc-5649-as-a-mode-of-encrypt)) |
| ChaCha20-Poly1305 |  |  |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 |  | Refused by the server ([checks](#check-10-chacha20-poly1305)) |
| ChaCha20 |  |  |  | ❌ | ❌ | ❌ | 0/2 | 0/2 | 0/2 |  | Refused by the server ([checks](#check-10-chacha20)) |
| 3DES-CBC |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-10-3des-cbc)) |
| RSA-OAEP |  |  |  | ✅ | ✅ | ✅ | 5/5 | 5/5 | 5/5 |  |  |
| RSA PKCS#1 v1.5 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| RSA-OAEP with AES-128-GCM (hybrid) |  |  |  | · | · | · | – | – | – |  |  |
| ECIES (NIST curves) |  |  |  | ❌ | ❌ | ❌ | 0/3 | 0/3 | 0/3 |  | Refused by the server ([checks](#check-10-ecies-nist-curves)) |
| Salsa sealed box (X25519) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-10-salsa-sealed-box-x25519)) |

## 11. Algorithms: Sign and Signature Verify

| Algorithm | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| RSASSA-PSS, SHA-256 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 |  | Refused by the server ([checks](#check-11-rsassa-pss-sha-256)) |
| RSASSA-PSS, SHA-384 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| RSASSA-PSS, SHA-512 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| RSA PKCS#1 v1.5, SHA-1 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-11-rsa-pkcs1-v15-sha-1)) |
| RSA PKCS#1 v1.5, SHA-256 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| RSA PKCS#1 v1.5, SHA-384 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| RSA PKCS#1 v1.5, SHA-512 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| ECDSA P-256, SHA-256 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 2/3 | 2/3 | 2/3 |  | Refused by the server ([checks](#check-11-ecdsa-p-256-sha-256)) |
| ECDSA P-384, SHA-384 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| ECDSA P-521, SHA-512 |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| ECDSA secp256k1, SHA-256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-11-ecdsa-secp256k1-sha-256)) |
| Ed25519 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-11-ed25519)) |
| Ed448 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-11-ed448)) |
| Digested Data (RSASSA-PSS, SHA-256) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | The server: [E5](#e5-sign-with-digested-data-hashes-again) Sign with Digested Data hashes again |
| Digested Data (RSA PKCS#1 v1.5, SHA-256) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | The server: [E5](#e5-sign-with-digested-data-hashes-again) Sign with Digested Data hashes again |
| Digested Data (ECDSA P-256, SHA-256) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | The server: [E5](#e5-sign-with-digested-data-hashes-again) Sign with Digested Data hashes again |
| ML-DSA-65 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/3 |  | The server: [E11](#e11-create-key-pair-of-a-post-quantum-algorithm-asks-for-a-cryptographic-length) Create Key Pair of a post-quantum algorithm asks for a Cryptographic Length |
| JWS: RS256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| JWS: PS256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | The server: [E29](#e29-the-salt-of-rsassa-pss-is-always-the-longest) The salt of RSASSA-PSS is always the longest |
| JWS: ES256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Undetermined: [E6](#e6-no-ec-key-pair-can-be-created) No EC key pair can be created |
| JWS: EdDSA (Ed25519) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-11-jws-eddsa-ed25519)) |

## 12. Algorithms: MAC and MAC Verify

| Algorithm | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| HMAC-MD5 |  |  |  | ❌ | ❌ | ❌ | 0/3 | 0/3 | 0/3 |  | Refused by the server ([checks](#check-12-hmac-md5)) |
| HMAC-SHA1 |  |  |  | ❌ | ❌ | ❌ | 0/3 | 0/3 | 0/3 |  | Refused by the server ([checks](#check-12-hmac-sha1)) |
| HMAC-SHA224 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  | Refused by the server ([checks](#check-12-hmac-sha224)) |
| HMAC-SHA256 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  | Refused by the server ([checks](#check-12-hmac-sha256)) |
| HMAC-SHA384 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  | Refused by the server ([checks](#check-12-hmac-sha384)) |
| HMAC-SHA512 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  | Refused by the server ([checks](#check-12-hmac-sha512)) |
| HMAC-SHA3-224 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  | Refused by the server ([checks](#check-12-hmac-sha3-224)) |
| HMAC-SHA3-256 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  | Refused by the server ([checks](#check-12-hmac-sha3-256)) |
| HMAC-SHA3-384 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  | Refused by the server ([checks](#check-12-hmac-sha3-384)) |
| HMAC-SHA3-512 |  |  |  | ⚠️ | ⚠️ | ⚠️ | 1/3 | 1/3 | 1/3 |  | Refused by the server ([checks](#check-12-hmac-sha3-512)) |
| AES-CMAC |  |  |  | ❌ | ❌ | ❌ | 0/3 | 0/3 | 0/3 |  | Refused by the server ([checks](#check-12-aes-cmac)) |
| AES-GMAC |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-12-aes-gmac)) |

## 13. Algorithms: Hash

| Algorithm | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| MD5 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-13-md5)) |
| SHA-1 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| SHA-224 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| SHA-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| SHA-384 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| SHA-512 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| SHA-512/224 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-13-sha-512224)) |
| SHA-512/256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-13-sha-512256)) |
| SHA3-224 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| SHA3-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| SHA3-384 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| SHA3-512 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| RIPEMD-160 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-13-ripemd-160)) |

## 14. Algorithms: Derive Key

| Method | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| PBKDF2, SHA-1 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| PBKDF2, SHA-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| PBKDF2, SHA-512 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| HKDF, SHA-256 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-14-hkdf-sha-256)) |
| HKDF, SHA-512 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-14-hkdf-sha-512)) |
| HASH, SHA-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| HMAC, SHA-256 |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| ENCRYPT |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-14-encrypt)) |
| NIST 800-108-C |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-14-nist-800-108-c)) |
| NIST 800-108-F |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-14-nist-800-108-f)) |
| NIST 800-108-DPI |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-14-nist-800-108-dpi)) |
| Asymmetric Key |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-14-asymmetric-key)) |
| AWS Signature Version 4 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-14-aws-signature-version-4)) |

## 15. Algorithms: key wrapping (Get, Export, Register, Import)

| Scheme | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| AES Key Wrap (RFC 3394) |  |  |  | ⚠️ | ⚠️ | ⚠️ | 3/4 | 3/4 | 3/4 |  | The server: [E19](#e19-get-as-registered-returns-a-registered-wrapped-key-unwrapped) Get As Registered returns a registered wrapped key unwrapped |
| AES Key Wrap with Padding (RFC 5649) |  |  |  | ⚠️ | ⚠️ | ⚠️ | 3/4 | 3/4 | 3/4 |  | The server: [E19](#e19-get-as-registered-returns-a-registered-wrapped-key-unwrapped) Get As Registered returns a registered wrapped key unwrapped |
| AES-GCM |  |  |  | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-15-aes-gcm)) |
| RSA-OAEP |  |  |  | ❌ | ❌ | ❌ | 0/3 | 0/3 | 0/3 |  | Refused by the server ([checks](#check-15-rsa-oaep)) |
| RSA PKCS#1 v1.5 |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-15-rsa-pkcs1-v15)) |
| RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-15-rsa-aes-key-wrap-ckm_rsa_aes_key_wrap)) |
| Wrapped for a cloud (RSA-OAEP, then RFC 5649) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | The server: [E4](#e4-rsa-key-wrapping-is-always-pkcs1-v15) RSA key wrapping is always PKCS#1 v1.5 |
| ECIES (NIST curves) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-15-ecies-nist-curves)) |
| Salsa sealed box (X25519) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-15-salsa-sealed-box-x25519)) |
| Encoding Option: TTLV Encoding |  |  |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Wrapping Method: MAC/sign |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-15-wrapping-method-macsign)) |

## 16. Attributes

Claims from: User Guide, table 43 (KMIP Attributes) and section 3.3.2.

| Attribute | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Activation Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Alternative Name | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Always Sensitive | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Application Specific Information | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Archive Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Certificate Attributes | — | — |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 | ≠ |  |
| Certificate Length | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Certificate Type | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Certify Counter | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server: [E20](#e20-kmip-30-counters-are-not-returned-for-a-key) KMIP 3.0 counters are not returned for a key |
| Comment | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Compromise Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Compromise Occurrence Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Contact Information | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Credential Link | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| Cryptographic Algorithm | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Cryptographic Domain Parameters | ✅ | ✅ |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 | ≠ | Refused by the server ([checks](#check-16-cryptographic-domain-parameters)) |
| Cryptographic Length | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Cryptographic Parameters | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Cryptographic Usage Mask | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Deactivation Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |  |
| Deactivation Reason | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| Decrypt Counter | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server: [E20](#e20-kmip-30-counters-are-not-returned-for-a-key) KMIP 3.0 counters are not returned for a key |
| Description | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Destroy Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Digest | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Digital Signature Algorithm | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Encrypt Counter | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server: [E20](#e20-kmip-30-counters-are-not-returned-for-a-key) KMIP 3.0 counters are not returned for a key |
| Extractable | ✅ | ✅ |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |  |
| Fresh | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Group Link | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server's design: [E10](#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied) The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied |
| Initial Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Key Format Type | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Key Value Location | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Key Value Present | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Last Change Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Lease Time | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Link | ✅ | ✅ |  | ⚠️ | ⚠️ | N/A | 2/4 | 2/4 | – | ≠ | Undetermined: [E6](#e6-no-ec-key-pair-can-be-created) No EC key pair can be created |
| Name | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Never Extractable | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| NIST Key Type | — | — |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 | ≠ |  |
| NIST Security Category | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server: [E11](#e11-create-key-pair-of-a-post-quantum-algorithm-asks-for-a-cryptographic-length) Create Key Pair of a post-quantum algorithm asks for a Cryptographic Length |
| Object Class | — | — |  | N/A | N/A | ✅ | – | – | 1/1 |  |  |
| Object Group | ✅ | ✅ |  | ✅ | ✅ | N/A | 2/2 | 2/2 | – |  |  |
| Object Type | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Opaque Data Type | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | The server: [E23](#e23-opaque-data-type-is-not-returned) Opaque Data Type is not returned |
| Original Creation Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| PKCS#12 Friendly Name | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Process Start Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Protect Stop Date | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Protection Level | — | — |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 | ≠ |  |
| Protection Period | — | — |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 | ≠ |  |
| Protection Storage Mask | — | — |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-16-protection-storage-mask)) |
| Quantum Safe | — | — |  | ⚠️ | ⚠️ | ⚠️ | 1/2 | 1/2 | 1/2 | ≠ | Refused by the server ([checks](#check-16-quantum-safe)) |
| Random Number Generator | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Revocation Reason | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Rotate Automatic | N/A | — |  | N/A | ✅ | ✅ | – | 1/1 | 1/1 | ≠ |  |
| Rotate Date | N/A | — |  | N/A | ❌ | ❌ | – | 0/1 | 0/1 |  | Neither: [E24](#e24-rotate-date-rotate-generation-and-rotate-latest-after-re-key) Rotate Date, Rotate Generation and Rotate Latest after Re-key |
| Rotate Generation | N/A | — |  | N/A | ❌ | ❌ | – | 0/1 | 0/1 |  | Neither: [E24](#e24-rotate-date-rotate-generation-and-rotate-latest-after-re-key) Rotate Date, Rotate Generation and Rotate Latest after Re-key |
| Rotate Interval | N/A | — |  | N/A | ✅ | ✅ | – | 2/2 | 2/2 | ≠ |  |
| Rotate Latest | N/A | — |  | N/A | ❌ | ❌ | – | 0/2 | 0/2 |  | Neither: [E24](#e24-rotate-date-rotate-generation-and-rotate-latest-after-re-key) Rotate Date, Rotate Generation and Rotate Latest after Re-key |
| Rotate Name | N/A | — |  | N/A | ✅ | ✅ | – | 3/3 | 3/3 | ≠ |  |
| Rotate Offset | N/A | — |  | N/A | ✅ | ✅ | – | 2/2 | 2/2 | ≠ |  |
| Sensitive | ✅ | ✅ |  | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Short Unique Identifier | — | — |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 | ≠ |  |
| Sign Counter | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server: [E20](#e20-kmip-30-counters-are-not-returned-for-a-key) KMIP 3.0 counters are not returned for a key |
| Signature Verify Counter | — | — |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server: [E20](#e20-kmip-30-counters-are-not-returned-for-a-key) KMIP 3.0 counters are not returned for a key |
| State | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Unique Identifier | ✅ | ✅ |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Usage Limits | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| Vendor Attribute | ✅ | ✅ |  | ✅ | ✅ | ✅ | 3/3 | 3/3 | 3/3 |  |  |
| X.509 Certificate Identifier | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| X.509 Certificate Issuer | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |
| X.509 Certificate Subject | ✅ | ✅ |  | ✅ | ✅ | ✅ | 2/2 | 2/2 | 2/2 |  |  |

- **Vendor Attribute**: Stored, not interpreted.

## 17. What each KMIP version defines

| Rule | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Query Operations: only operations of the version |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Query Objects: only object types of the version |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Get Attributes: every attribute as the version defines it |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Links: Link (2.0, 2.1), an attribute for each type (3.0) |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Groups: Object Group (2.0, 2.1), Group Link (3.0) |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-17-groups-object-group-20-21-group-link-30)) |
| Unique Identifier: a Name Reference (3.0) |  |  |  | N/A | N/A | ❌ | – | – | 0/1 |  | The server: [E25](#e25-get-by-a-name-reference-is-not-resolved) Get by a Name Reference is not resolved |

## 18. Crypto-agility: changing keys and algorithms

| Behaviour | Claimed 2.0 | Claimed 2.1 | Claimed 3.0 | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Re-key: the Name moves to the new key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Re-key: the old key still decrypts |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Re-key: a new Cryptographic Length |  |  |  | ❌ | ❌ | ❌ | 0/1 | 0/1 | 0/1 |  | Refused by the server ([checks](#check-18-re-key-a-new-cryptographic-length)) |
| Locate by Name and State: the key in use after Re-key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Locate by Rotate Name and Rotate Latest |  |  |  | N/A | ✅ | ✅ | – | 1/1 | 1/1 |  |  |
| Batch: Decrypt with Ephemeral, then Encrypt of its output |  |  |  | ✅ | ✅ | ❌ | 1/1 | 1/1 | 0/1 |  | The server: [E26](#e26-ephemeral-is-not-followed-in-kmip-30) Ephemeral is not followed in KMIP 3.0 |
| Replacement links written by the client |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Rotate Automatic: a short interval rotates the key |  |  |  | N/A | ❌ | ❌ | – | 0/1 | 0/1 |  | Undetermined: [E27](#e27-rotate-automatic-did-not-rotate-a-key) Rotate Automatic did not rotate a key |
| Quantum Safe: AES-128 for 13 years is refused (QS-M-2) |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Opaque Object: Last Change Date follows a change |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Protect Stop Date: past it, Encrypt is refused |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Set Constraints: a Create outside them is refused |  |  |  | N/A | ❌ | ❌ | – | 0/1 | 0/1 |  | The server: [E28](#e28-constraints-are-accepted-and-not-enforced) Constraints are accepted and not enforced |
| Application Specific Information: two instances in one Create |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Application Specific Information: 1024 characters of Application Data |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Application Specific Information: in the common attributes of Create Key Pair |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Application Specific Information: kept by Register |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Application Specific Information: Re-key gives it to the new key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: a key by recipe |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: a key pair by recipe |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: whether the server can make its keys |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: what a rule refuses is not sent |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: a field a rule fills in |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: warn mode sends and reports |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: the mark of the policies in a key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: the inventory |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: a new version while the program runs |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: a key rotated by its name |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: a key pair rotated by its name |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: a key that is not due is not rotated |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: a key migrated to what the recipe says now |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: data encrypted again inside the server |  |  |  | ✅ | ✅ | ❌ | 1/1 | 1/1 | 0/1 |  | The server: [E26](#e26-ephemeral-is-not-followed-in-kmip-30) Ephemeral is not followed in KMIP 3.0 |
| Policy: data encrypted again through the program |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Policy: two signatures of a document |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Envelope: seal and open |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Envelope: a changed byte or another context is refused |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Envelope: rewrap to another key |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Envelope: rewrap of files, resumable |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Certificates: the one that ends soon |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |
| Certificates: one issued again |  |  |  | ✅ | ✅ | ✅ | 1/1 | 1/1 | 1/1 |  |  |

<!-- End of the tables of the report. -->

## The differences

Analysis of the results above, which `kmipkit-verify`
(`verifications/runners/rust`) generates.

- Server: Utimaco Enterprise Secure Key Manager 8.54.9, the virtual appliance
  (vESKM) on Hyper-V with a trial licence, KMIP on port 5696 (TTLV over TLS,
  mutual TLS). The server answers *Query* with the vendor identification
  `Utimaco Inc.` and no server name or version, which is why the report is
  titled "KMIP server". The same appliance was first measured as 8.50.0, on
  2026-12-11 ([what changed](#from-8500-to-8549)).
- Configuration: a local certificate authority signs the server's and the
  client's certificates, and is the one chosen for *Certify* and
  *Re-certify*; client certificate authentication; one user, with every KMIP
  permission of its group turned on, also on the group of objects
  `kmipkit-interop-group`, created for the run. The server refuses some
  algorithms as not FIPS approved.
- Client: KMIPKit 0.3.0 and what is unreleased after it, KMIP 2.0, 2.1 and
  3.0, run on 2026-12-12 and 2026-12-16, on 2026-12-22 with what KMIPKit
  1.2.0 adds, and on 2026-12-23 with what 1.3.0 adds, which is what the
  tables show.
- Claims:
  [`utimaco-eskm-8.54.9.claims`](../../verifications/vendors/utimaco/claims/utimaco-eskm-8.54.9.claims),
  transcribed from the vendor's User Guide of 8.54. It covers KMIP 2.0 and
  2.1, and the operations, managed objects and attributes: the guide details
  nothing of 3.0 and has no tables of formats or algorithms.
- Standards: the OASIS *KMIP Specification* 2.0, 2.1 and 3.0 in `KMIP-Docs/`.

"Verified" means a check of the suite showed it. "`kmipkit-probe`" means the
probe's report has the requests. "By hand" means a request
made apart from the suite showed it, with the library's Python package; what
was sent is described. "Not analysed" means the report has the failure and
nobody has yet decided whose it is. E9 was measured by hand on 8.50.0, and not
again on 8.54.9; E4, E5 and E6 were, on 2026-12-23.

### Headline

629 checks in each of three configurations (1887 in total), each tried the
standard way and, if that does not pass, the flexible way.

| | TTLV/TLS |
|---|---:|
| KMIP 2.0 | 405 |
| KMIP 2.1 | 427 |
| KMIP 3.0 | 420 |

Ten of the checks are new, with 1.3.0, and of the others none changed. Five of
them pass: JWS RS256, the two of certificates, and a key of another server with
*Import* and with *Register*. The other five are E4, E5, E6, E29 and Ed25519,
which it does not offer.

No check passes only the flexible way. Most of what does not pass is what
this server does not offer and refuses cleanly: algorithms that are not FIPS
approved, Curve25519 and Curve448, post-quantum algorithms, HKDF and the NIST
800-108 derivations, PGP keys, PKCS#11, XML and JSON. The rest is below.

- **Of what the vendor documents as supported, 184 of 206 pass with every
  check** ([below](#against-what-the-server-documents)): 106 operations,
  objects, attributes and others, in each of KMIP 2.0 and 2.1. Each of the
  other 22, in 11 rows, has its reason.
- **This is the first real server that speaks KMIP 3.0 to the library.** The
  library needed no change on 2026-12-12. The verifications did
  ([below](#what-the-runs-found-in-the-verifications)).
- **One setting is needed, and only in 2.x:** `UnreadableAttributes::Keep`
  (E2). `kmipkit-probe` measured it on both versions, and it is the built-in
  profile `utimaco_eskm`; the report of the verification does not show it:
  there a full *Get Attributes* passes over 2.0 and 2.1 without the setting too. Why the
  two differ is not known, and has to be measured again.
- **One defect of the library was found and fixed:** in 3.0 a link went as an
  Identifier, not as a Reference (3.0, 4.35). Of the
  nine "library error" of the report, six are the library refusing the answer of
  E1, and three, refusing a signature that is not the one it asked for (E29). The six "transport error" are the server refusing TLS 1.3, in two
  rows, which it does not document.
- **What only KMIP 3.0 has is mostly not measured.** *Deactivate*,
  *Obliterate*, *Create User*, *Create Group* and *Create Credential* answer
  *Permission Denied* to the user of the run, and the console has no
  permission for them. Over 3.0 the library's `retire` sends *Deactivate*.
- The same verification in C, Java, C#, C++, Python and Go gave the same outcome for
  every check on 2026-12-22, and in Python on 2026-12-23.

### Summary of verdicts

| | What | Verdict | How |
|---|---|---|---|
| E1 | *Query Extension Map*: *Extension Type* is an Integer | ESKM | Verified |
| E2 | *Object Class*, an attribute of 3.0, in the answers of 2.0 and 2.1 | ESKM | `kmipkit-probe` |
| E3 | Withdrawn: *Discover Versions* is right | None | Verified |
| E4 | A key wrapped with an RSA key is always wrapped with PKCS#1 v1.5, whatever padding is asked for | ESKM | By hand |
| E5 | *Sign* with *Digested Data* hashes the digest again | ESKM | By hand |
| E6 | *Create Key Pair* of any EC key fails | Undetermined | By hand |
| E7 | *Import* does not keep the identifier it is given | ESKM | Verified |
| E8 | *Get* with no *Key Format Type* returns the format the key was registered in | ESKM | Verified |
| E9 | A public key registered as PKCS#8 is stored and then cannot be used, if it is EC | Ambiguous | By hand |
| E26 | In KMIP 3.0, the output that *Ephemeral* says to leave out is returned | ESKM | Verified |
| E27 | *Rotate Automatic* did not rotate a key when its interval passed | Undetermined | Verified |
| E28 | *Set Constraints* is accepted and not enforced | ESKM | Verified |
| E29 | RSASSA-PSS is signed with the longest salt, whatever *Salt Length* says | ESKM | Verified |

### E1. Extension Type is an Integer

*Whose:* the server. *Rows:* 1 Query; 5 Extension Information.

*Query* with *Query Extension Map* is answered with *Extension Information*
structures whose *Extension Type* is an Integer. The table of the structure
*Extension Information* gives it the encoding "Enumeration (Item Type)", in
2.1 and 3.0 alike. The library does not read the response, and no setting
makes it: `UnreadableAttributes::Keep` is about attributes. `send_raw`
returns the payload as the server wrote it.

Checks: "Query / Query Extension Map" and "Extension Information / returned
by Query Extension Map", in the three versions.

### E2. Object Class in KMIP 2.0 and 2.1

*Get Attributes* with no list of attributes returns *Object Class*, which
exists from KMIP 3.0, also in a message of 2.0 or 2.1. By default the library
does not read a response with an attribute that is not of its version; with
`UnreadableAttributes::Keep` it reads the rest and keeps that one apart. This
is the one setting of the profile `kmipkit-probe` writes for this server.

### E3. Withdrawn

An earlier run said that *Discover Versions* ignores the versions the client
lists. It was a defect of the check: it listed 3.0, 2.1 and 2.0, and expected
only 2.1 and 2.0. The server answers the three, which is right. The check was
corrected in commit `a3973f4`.

### E4. RSA key wrapping is always PKCS#1 v1.5

*Whose:* the server. *Rows:* 15 Wrapped for a cloud (RSA-OAEP, then RFC 5649).

Measured on 8.50.0. On 8.54.9 the server refuses to wrap with an RSA key at
all ([above](#from-8500-to-8549)): *Cryptographic Failure*, `CRYPTO`. Again on
2026-12-23, over 2.1 and 3.0: an AES-256 key, *Active* or *Pre-Active*, a P-256
and an RSA-2048 one, for [the three clouds](../byok.md). What follows is of
8.50.0.

*Get* with a *Key Wrapping Specification* (Wrapping Method Encrypt, an RSA
public key, Encoding Option No Encoding) was sent with five sets of
Cryptographic Parameters: Padding Method OAEP with SHA-256, OAEP with SHA-1,
OAEP with no hash, PKCS1 v1.5, and None with SHA-256. Each answer was
decrypted with the bare RSA operation, to see the padding: every one starts
with the bytes `00 02`, the padding of PKCS#1 v1.5, and holds the 32 bytes of
the key. No answer says so: the *Key Wrapping Data* repeats what was asked.

A client that asks for OAEP gets a key under a weaker padding without
knowing. The checks "RSA-OAEP / Get wrapped", for SHA-256 and SHA-1, fail
because OpenSSL cannot open the result as OAEP; "RSA-AES Key Wrap" fails
because the result has only the 256 bytes of one RSA block.

### E5. Sign with Digested Data hashes again

*Whose:* the server. *Rows:* 11 Digested Data (RSASSA-PSS, SHA-256); 11 Digested Data (ECDSA P-256, SHA-256); 11 Digested Data (RSA PKCS#1 v1.5, SHA-256).

*Sign* was sent with *Digested Data*, the SHA-256 of a message, and the
parameters of RSASSA-PSS with SHA-256, then of ECDSA with SHA-256. The
signature does not verify over the message. It verifies over the digest
taken as the message: the server hashed what was already a digest. The table
of *Sign* calls the field "the digested data to be signed". With *Data* both
signatures verify over the message.

No other form of the request was found that signs a digest as it is
(2026-12-23, KMIP 2.1): with a *Hashing Algorithm* it hashes; without one it
answers `CRYPTO`; without *Cryptographic Parameters*, `MISSING-MANDATORY-FIELD`.
So nothing works that is given only the digest: `Prehashed` in Python, `Sign` in
Go (and, not run, `SignHash` in C# and `NONEwithECDSA` in Java), `CKM_RSA_PKCS` and `CKM_ECDSA` in PKCS#11 (the agent of
SSH), and a message of more than 1 MiB with a [platform key](../platform-keys.md),
which is hashed in the program. The library checks each signature and gives an
error, not a wrong one.

Checks: "Digested Data (RSASSA-PSS, SHA-256)", "Digested Data (ECDSA
P-256, SHA-256)" and "Digested Data (RSA PKCS#1 v1.5, SHA-256)".

### E6. No EC key pair can be created

*Whose:* undetermined. *Rows:* 16 Link; 11 JWS: ES256.

*Create Key Pair* was sent in 45 forms: the algorithm EC, ECDSA or ECDH; the
curves P-256, P-384 and P-521; with the length, the curve or both; and the
algorithm, length and curve in the common attributes, in those of each key,
or in all three. Every one is refused with *General Failure* (`FAILED`, or
`GENERATE_FAILED` when no curve is named). RSA pairs are created. EC keys
registered by the client sign and verify.

Whether the appliance can generate EC keys with another configuration or
licence was not found out, hence the verdict. The post-quantum algorithms are
refused otherwise (`MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength`).

### E7. Import does not keep the identifier

*Whose:* the server. *Rows:* 1 Import.

*Import* with a *Unique Identifier* stores the object under an identifier of
the server's. The check of *Replace Existing* then fails as a consequence: a
second *Import* "over" the first is another object.

What *Import* makes cannot be removed. Each full run leaves six such keys on
the server, two in each version. By hand, on 2026-12-16: *Get* returns the
key; *Revoke* answers *Item Not Found*; *Destroy*, *Invalid State Transition*,
as the key is Active; *Deactivate*, *Permission Denied*. A program that has to
be able to destroy a key should *Register* it, not *Import* it.

### E8. The default format of Get is the format of Register

*Whose:* the server. *Rows:* 7 RSA Private Key: PKCS#1; 7 RSA Public Key: PKCS#1; 7 EC Private Key: Transparent EC Private Key; 7 EC Public Key: Transparent EC Public Key.

The specification has a table of the default *Key Format Type* by object,
which "SHALL be produced by KMIP servers": PKCS#1 for RSA keys, the
transparent structures for EC keys. This server returns a key in the format
it was registered in. The six checks "the default format of Get" show it.

It also converts only some formats to others: an RSA public key is returned
as X.509 only if it was registered so, and an EC public key is never returned
as PKCS#8.

### E9. Public keys as PKCS#8

The specification describes PKCS#8 as a format of private keys, and many
servers take a SubjectPublicKeyInfo under that name. This one stores an EC
public key registered so, and then refuses to use it (*Signature Verify*, or
*Get* in another format: `KERR4042:INVALID-KEY_FORMAT`). Registered as X.509
or as a Transparent EC Public Key the same key verifies signatures. RSA
public keys work in the three formats.

The verifications registered their public keys as PKCS#8 and now use X.509.

### E10. The operations of KMIP 3.0 on users, groups, credentials, and Deactivate and Obliterate, are denied

*Whose:* the server's design. *Rows:* 1 Create Credential; 1 Create Group; 1 Create User; 1 Deactivate; 1 Obliterate; 4 User; 4 Group; 4 Password Credential; 4 Device Credential; 4 One Time Password Credential; 4 Hashed Password Credential; 16 Credential Link; 16 Deactivation Reason; 16 Group Link.

Over KMIP 3.0 the checks sent Create Credential, Create Group, Deactivate and Obliterate on new objects, and each was answered Permission Denied (DENIED). The user of the run has every KMIP permission the console offers, and the console has none for these operations. Query Operations in 3.0 lists all five as supported. KMIP 3.0 lists Permission Denied among the errors of each of them (6.1.9, 6.1.10, 6.1.13, 6.1.14, 6.1.41), and who may do what is server policy. So nothing contradicts KMIP, but no client can use them on this appliance as configured. The attribute rows fail only because the object they need cannot be made.

### E11. Create Key Pair of a post-quantum algorithm asks for a Cryptographic Length

*Whose:* the server. *Rows:* 1 Decapsulate; 1 Encapsulate; 7 ML-KEM Private Key: Seed Private Key; 9 ML-KEM-768; 9 ML-DSA-65; 9 SLH-DSA-SHA2-128s; 11 ML-DSA-65; 16 NIST Security Category.

Over KMIP 3.0 the checks sent Create Key Pair with ML-KEM-768, ML-DSA-65 or SLH-DSA-SHA2-128s and no Cryptographic Length. The server answered Invalid Message, `MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength`. KMIP 3.0, 6.1.11, requires the length only "for algorithms with a variable length key"; these parameter sets fix their sizes, and the same section says the two keys of a post-quantum pair may have different lengths. The 2.0 and 2.1 lines of these rows are the library refusing values that do not exist in those versions, which is right.

With a length the server does not take them either. By hand, on 2026-12-22, over KMIP 3.0: the same request for each of the three, with a Cryptographic Length in the common attributes (the bits of the private key, those of the public key, and the number in the algorithm's name) and with one for each key, was answered Feature Not Supported, `CRYPTOGRAPHIC_ALGORITHM not supported:`. An RSA-2048 pair asked for the same way was created. So the server does not have these algorithms, which it may; what departs from KMIP is that it asks first for a field the request does not need, and so gives another reason.

### E12. Locate by Usage Limits also finds objects without it

*Whose:* the server. *Rows:* 1 Locate.

The check created one AES key with Usage Limits (total 1000, unit Object) and one without, then sent Locate with that Usage Limits. The answer listed both keys. KMIP 2.1, 6.1.28, says returned objects SHALL match all attributes in the request, and that with Usage Limits the candidates SHALL have a Usage Limits Count and Total equal to or larger than those asked for; an object without the attribute has neither. The same in 2.0 and 3.0. Verified by the check in the three versions.

### E13. Features the server refuses cleanly in a check of something else

*Whose:* the server's design. *Rows:* 1 Locate; 7 Private Key: PKCS#12.

Two Locate checks first create a key with Protection Storage Mask or Quantum Safe; the server refuses that Create (Protection Storage Unavailable, and General Failure `KERR4049:QuantumSafe:Unavailable`), so the Locate is never measured. The PKCS#12 check sends Import of a private key as a PKCS#12 key block, which the server refuses with Feature Not Supported in 2.0 and 2.1. KMIP 2.1 has Protection Storage Unavailable and Feature Not Supported for exactly this (11.46), and the vendor's guide does not claim these features. A General Failure for Quantum Safe is a poor reason, but a refusal is allowed.

### E14. TLS 1.3 is not offered

*Whose:* the server. *Rows:* 3 TLS 1.3; 3 TLS 1.3 with X25519MLKEM768.

The check connected accepting only TLS 1.3 and the server ended the handshake with the alert "protocol version"; so did it when the post-quantum group X25519MLKEM768, which needs TLS 1.3, was offered. With TLS 1.2 it works. The KMIP Profiles 2.1, 3.1.1 (Basic Authentication Suite), say conformant servers SHALL support TLS 1.3 and SHALL NOT support TLS 1.0 or 1.1, which this server also has; the Profiles of 3.0 say the same. The Specification itself does not name a TLS version, so this binds the server only as far as it claims a profile.

### E15. Query Validations returns no Validation Information

*Whose:* neither. *Rows:* 5 Validation Information.

Query with Query Validations succeeds (that check passes) but carries no Validation Information, and the base-object check counts only a non-empty answer. KMIP 2.1, 6.1.40, says zero or more Validation Information fields SHALL be returned and "a server MAY elect to return no validation information". The server is right and the library read the answer; the row can only not be measured on this server.

### E16. Register of a Transparent EC Private Key is refused

*Whose:* the server. *Rows:* 7 EC Private Key: Transparent EC Private Key.

The check registered a P-256 private key as a Transparent EC Private Key (Recommended Curve and D). The server answered General Failure `KERR4042:PARAM_PUB_KEY`, which reads as a demand for the public point. KMIP 2.1, 3.11, defines the structure with exactly Recommended Curve and D, both required, and no public key; the same in 2.0 and 3.0 (3.12). The server does return keys in this format when asked (that check passes). If it does not take the format, Key Format Type Not Supported would be the reason to give.

### E17. Get ignores Key Compression Type X9.62 Compressed Prime

*Whose:* the server. *Rows:* 7 Key Compression Type: EC Public Key Type X9.62 Compressed Prime.

The check registered a P-256 public key and sent Get with Key Format Type Transparent EC Public Key and Key Compression Type X9.62 Compressed Prime. Get succeeded, but the Q String was not a 33-byte point starting with 02 or 03. KMIP 2.1, 6.1.19, says the field "determines the compression method", and has the reason Key Compression Type Not Supported for a server that cannot (11.46). The server neither compressed nor refused.

### E19. Get As Registered returns a registered wrapped key unwrapped

*Whose:* the server. *Rows:* 15 AES Key Wrap (RFC 3394); 15 AES Key Wrap with Padding (RFC 5649).

The check wrapped an AES key with OpenSSL and registered the wrapped bytes with their Key Wrapping Data. Get with Key Wrap Type Not Wrapped returned the right key, so the server unwrapped it. Get with Key Wrap Type As Registered returned the key unwrapped, with no Key Wrapping Data. KMIP 2.1, 6.1.19 and 11.29, has the client choose As Registered, and the reason Key Wrap Type Not Supported if the server cannot. The server stores the key unwrapped and answers as if the field were not there.

### E20. KMIP 3.0 counters are not returned for a key

*Whose:* the server. *Rows:* 16 Certify Counter; 16 Decrypt Counter; 16 Encrypt Counter; 16 Sign Counter; 16 Signature Verify Counter.

Over KMIP 3.0 the checks created an AES key or an RSA pair, used it or not, and sent Get Attributes for the counter. The answer did not have it. KMIP 3.0, 4.13.2 to 4.13.5, says each SHALL always have a value, is set by the server at Create, Register and Import, and applies to Cryptographic Objects. Verified by the checks.

### E23. Opaque Data Type is not returned

*Whose:* the server. *Rows:* 16 Opaque Data Type.

The check registered an Opaque Object and sent Get Attributes for Opaque Data Type; the answer did not have it. KMIP 2.1, 4.37, says the server SHALL set it when the object is registered and it SHALL always have a value. Same in 2.0 and in 3.0 (4.42). Verified by the check in the three versions.

### E24. Rotate Date, Rotate Generation and Rotate Latest after Re-key

*Whose:* neither. *Rows:* 16 Rotate Date; 16 Rotate Generation; 16 Rotate Latest.

The checks created an AES key, activated it, sent Re-key, and read the attribute on the new key; the server returned none. KMIP 2.1, 4.49, 4.50 and 4.52, say these attributes need not always have a value and are set "when the object is rotated"; the text of Re-key (6.1.44) does not mention them. Only the description of Rotate Generation counts Re-key operations. So KMIP does not clearly require them after a Re-key; the check reads it that way. The second Rotate Latest check, the replaced key is not the latest, does not pass either: neither key has the attribute, so nothing says which one is. *Locate* by Rotate Name and Rotate Latest does find the new key.

### E25. Get by a Name Reference is not resolved

*Whose:* the server. *Rows:* 17 Unique Identifier: a Name Reference (3.0).

Over KMIP 3.0 the check created an AES key with a Name and sent Get whose Unique Identifier is that name with the item type Name Reference (0x0E, which the library writes as KMIP 3.0 Table 571 says). The server answered Object Not Found, as if it took the name as an identifier. KMIP 3.0, 4.68, says that when a Unique Identifier refers to an object the encoding may be a Name Reference, a late binding to the object with that Name, and that all such tags must support it. PQCToday 0.17.0 answers the same, so no server has yet shown the request working.

### E26. Ephemeral is not followed in KMIP 3.0

*Whose:* the server. *Rows:* 18 Batch: Decrypt with Ephemeral, then Encrypt of its output; 18 Policy: data encrypted again inside the server.

One message has a *Decrypt* with *Ephemeral* and an *Encrypt* whose *Data* is the output of the *Decrypt*. In 2.0 and 2.1, where *Ephemeral* is a Boolean, the server leaves the plaintext out of its answer and both checks pass. In 3.0 *Ephemeral* is an enumeration, and the library sends *Data*, "Only the Data tag is omitted from the Response Payload" (3.0, 11.21): the server returns the plaintext. The new ciphertext is right. `Guard::reencrypt` of `kmipkit-agility` sees the plaintext and answers with an error, but by then it has travelled, inside TLS, to the program. To encrypt again without that, use KMIP 2.1 with this server.

### E27. Rotate Automatic did not rotate a key

*Whose:* undetermined. *Rows:* 18 Rotate Automatic: a short interval rotates the key.

In 2.1 and 3.0 the check created a key with *Rotate Automatic* true and a *Rotate Interval* of 3 seconds, activated it and read it 4 seconds later: it had no replacement. KMIP 2.1, 4.48 and 4.51, says the server rotates the object when the interval has passed, and not how promptly. Whether this server does it later, or needs a setting, was not measured.

### E28. Constraints are accepted and not enforced

*Whose:* the server. *Rows:* 18 Set Constraints: a Create outside them is refused.

In 2.1 and 3.0 the check sent *Set Constraints* for symmetric keys of 256 bits only. The server answered *Success*, and then created an AES-128 key. KMIP has the operation set "the constraints that will be applied to Managed Objects during operations". Use the rules of `kmipkit-agility`, which are checked before a request is sent.

### E29. The salt of RSASSA-PSS is always the longest

*Whose:* the server. *Rows:* 11 JWS: PS256.

*Sign* with RSASSA-PSS and *Salt Length* 32 gives a signature whose salt is
of 222 bytes: the longest that fits in 2048 bits with SHA-256. With SHA-384 it
is of 206 and with SHA-512 of 190, whatever is asked, over 2.1 and 3.0
(2026-12-23). The hash and the mask are those asked for. KMIP 2.1, 4.16, has
*Salt Length* among the *Cryptographic Parameters*, and *Sign* (6.1.55) uses
those of the request. The server also refuses the *Digital Signature Algorithm*
RSASSA-PSS (`NOT_SUPPORTED`), so the library does not send it.

RFC 7518 (PS256, PS384, PS512) and TLS 1.3 fix the salt at the size of the hash,
so these signatures are of no use there, and no setting changes it. The library
says it as an error: the signature is not one of the public key. Use RS256 or
ES256. Who verifies with any salt (`CKM_SHA256_RSA_PKCS_PSS` with the longest
one, OpenSSL with `rsa_pss_saltlen:auto`) can use them.

### E30. Modify Attribute of a Name may leave the old one

*Whose:* the server. The check of *Modify Attribute* passes, since it changes a name once.

By hand, on 2026-12-24, over KMIP 2.0, 2.1 and 3.0, with the same result in each (and, in the last
two, also with 3 seconds between the requests):

1. *Create* an AES key with the *Name* `a`.
2. *Modify Attribute* with the *Current Attribute* `a` and the *New Attribute* `b`: *Success*.
   *Get Attributes* gives `b`.
3. *Modify Attribute* with the *Current Attribute* `b` and the *New Attribute* `c`: *Success*.
   *Get Attributes* gives `b` and `c`. A third change, to `d`, gives `b`, `c` and `d`.

So a change that follows another only adds. The first one after a *Create* or an *Add Attribute* does take a name
away, but the oldest, whatever *Current Attribute* says: of `a`, `b` and `c`, changing `c` to
`d` leaves `b`, `c` and `d`. *Locate* finds the object by any of the names it has.

They cannot be taken away with *Delete Attribute* either (tried over 2.1 and 3.0): with the *Current Attribute* it is refused, Item
Not Found (`NOT_FOUND`), and with an *Attribute Reference* the answer is *Success* and every name
is still there. KMIP 2.1, 6.1.34, and 3.0, 6.1.40, have *Modify Attribute* change the
instance that *Current Attribute* names.

Whoever renames an object here, with the library or
[Terraform](../terraform.md#use-it), should read its names after. The server gives a name to
one object only (`NOT_UNIQUE`), so one that was left cannot be used for another.

### Against what the server documents

The aim is that everything the ESKM documents as supported in KMIP 2.0 and
2.1 passes, and that what does not has a reason written here. The guide
(the User Guide of 8.54: tables 43, 165 and 166, and what it says of
batches, credentials, TLS and IPv6) documents 106 rows of the report as
supported: 206 claims, counting each of KMIP 2.0 and 2.1. **184 pass with
every check.** The other 22 are 11 rows, the same in both versions.

It started at 143 of 198, with the report of 8.50.0. What moved it:

| What | Rows it turned green |
|---|---|
| Checks that asked for more than KMIP does, corrected ([the list](#what-the-runs-found-in-the-verifications)) | Cancel, Poll, Process, Recover, Encrypt, Sensitive, Get Usage Allocation, Re-certify, the attributes of a certificate (six rows), Split Key, Validate, Key Value Location, Key Value Present |
| A group of objects created on the appliance, with permissions for the user's group | Object Group |
| New checks of what the guide documents and nothing checked | TLS 1.2, and one more check in Certify, Create Split Key and Credential |

#### What does not pass, and why

| Row | Passes | What does not | Whose |
|---|---|---|---|
| Certify | 1 of 3 | The server certifies a PKCS#10 request with its Local CA, and that passes. It refuses to certify a public key from attributes (*Permission Denied* if a subject is given, `KERR4058:Missing CertificateValue` if only a *Certificate Type*), and so also the check that first needs a self-signed issuer. | ESKM: KMIP has both forms (2.1, 6.1.7), the guide does not say only one is offered. By hand. |
| Create Split Key | 1 of 5 | An existing key is split, with XOR and GF(2^8). With no *Unique Identifier*, where KMIP has the server make the key, it answers `NO_BYTES`. GF(2^16) and the prime field: *Feature Not Supported*. | ESKM. By hand. |
| Join Split Key | 2 of 4 | The two methods above cannot make the parts. | ESKM |
| Delete Attribute | 1 of 2 | By *Current Attribute*: *Item Not Found*, for a *Name* and for a *Contact Information* the object has. By reference it passes. | ESKM. By hand. |
| Import | 0 of 2 | The identifier asked for is not kept. | ESKM, [E7](#e7-import-does-not-keep-the-identifier) |
| Query | 11 of 12 | *Query Extension Map*: *Extension Type* is an Integer. | ESKM, [E1](#e1-extension-type-is-an-integer) |
| Locate | 30 of 33 (2.1) | By *Usage Limits* it also finds objects without the attribute. The other two are attributes the guide does not document (*Protection Storage Mask*, *Quantum Safe*). | ESKM for the first; not claimed, the others |
| Cryptographic Domain Parameters | 0 of 1 | It is read after creating an EC key pair, and none can be created. | Undetermined, [E6](#e6-no-ec-key-pair-can-be-created) |
| Link | 2 of 4 | One check needs an EC key pair (E6). The other reads the link from a certificate to its public key, and the server certifies only requests, whose key is not an object on it. | E6, and nothing to measure |
| Credential | 2 of 4 | A made-up *Username and Password*, and a made-up *Device*, are refused (*Permission Denied*), as they should be. | Not measured: the run has no password of a user, only its certificate. |
| IPv6 | not tried | The run was given no IPv6 address of the server. | Not measured |

So, of the 11 rows: 7 are the server doing otherwise than its guide and KMIP
say (Certify, Create Split Key, Join Split Key, Delete Attribute, Import,
Query, Locate); 2 depend on E6 (Cryptographic Domain Parameters, Link); 2 were
not measured, for want of a password and of an IPv6 address (Credential,
IPv6). None is a defect of the library. The differences have not been
reported to the vendor.

KMIP 1.0 to 1.4 and TLS 1.0 and 1.1, which the server also has, are outside
this: the library speaks KMIP 2.0, 2.1 and 3.0 over TLS 1.2 or later.

### From 8.50.0 to 8.54.9

The appliance was upgraded between the two runs. Apart from what the
corrected checks changed, these outcomes are other than on 8.50.0:

| What | 8.50.0 | 8.54.9 |
|---|---|---|
| 3DES keys, HMAC-SHA1 keys | Created and used | Refused: `NOT_FIPS_APPROVED` |
| *Get* of a key wrapped with an RSA key (PKCS#1 v1.5, OAEP) | PKCS#1 v1.5 whatever was asked for (E4) | Refused: *Cryptographic Failure*, `CRYPTO`, also for PKCS#1 v1.5 |

Whether the appliance was set otherwise by the upgrade, or the software
does otherwise, was not found out.

### Not analysed

The report has these failures, and whose they are is not decided:

- 3.0: *Deactivate*, *Obliterate*, *Create User*, *Create Group*, *Create
  Credential*: *Permission Denied*. The console lists 53 KMIP permissions,
  and none is of these.
- 3.0: *Get* by a Name Reference: *Object Not Found*.
- 3.0: *Create Key Pair* of ML-KEM and ML-DSA is refused without a
  Cryptographic Length. *Encapsulate* with RSA: *Feature Not Supported*.
- *Signature Verify* with a registered certificate: refused without a
  Cryptographic Usage Mask, and with one, `BAD_DATA`.
- *MAC*: needs Cryptographic Parameters with the Cryptographic Algorithm,
  and does not take it from the key.
- AES-CMAC and ChaCha20: *Cryptographic Failure*.
- *Re-certify* with nothing but the certificate: `KERR4062:StoreCA not
  enabled`. With the PKCS#10 request sent again it passes, and
  `kmipkit certificate renew --request` renews with it. The console has
  no setting of that name.
- *Register* of a wrapped key: it comes back unwrapped.
- Attributes the server should set and does not return: Opaque Data Type,
  the three of rotation.

### What the runs found in the verifications

From the run on 8.50.0, fixed in commit `4c4a713`:

| Defect | Fix |
|---|---|
| C, Java, Python and Go compared a *Name* with the structure of 2.x; in 3.0 it is a Text String. | Both forms are the same name. |
| Public keys were registered as PKCS#8 (E9). | X.509. |
| In 3.0 the checks looked for the *Link* of 2.x; 3.0 has an attribute for each type of link. | The attribute of the version. |
| A certificate to verify with was registered with no Cryptographic Usage Mask. | It has one. |
| The ID Placeholder by leaving the *Unique Identifier* out counted as an error of the library in 3.0, where the field is required. | "Not in this version". |

From comparing with what the server documents, on 8.54.9. Each was a check
that asked for more than KMIP does, or for something of its own making:

| Check | What it did | What it does now |
|---|---|---|
| Cancel, Poll, Process of a value nobody was given | Took *Invalid Asynchronous Correlation Value* as a failure. | That reason is the one KMIP gives these operations for it (2.1, 6.1.5, 6.1.38, 6.1.39): it passes, with a note. |
| Recover | Of an object never archived. | *Archive*, *Recover*, *Get* (2.1, 6.1.42). |
| Encrypt, the IV from the server | Sent no IV and no *Random IV*. | *Random IV* in the Cryptographic Parameters (2.1, 4.16, 6.1.17). |
| An attribute set on an existing object | *Add Attribute*, also when the server gave the object the attribute on creating it (*Sensitive*). | *Modify Attribute* when the answer is *Attribute Single Valued*. |
| Get Usage Allocation | Of a key not yet Active. | *Activate* first. |
| Locate with Maximum Items and Offset Items | Marked its three keys with an *Object Group* of a new name, which this server refuses: a group is made by an administrator. | An *Application Specific Information*, which also exists in 3.0. |
| Re-certify, Validate and the attributes of a certificate the server issued | Needed *Certify* of a public key from attributes. | If that is refused, a PKCS#10 request, which the server signs with its authority; *Re-certify* sends the request again if the server asks. |
| Create Split Key | Gave one *Name* to all the parts (`NOT_UNIQUE`). | No *Name*. |
| Split Key, *Get* of a part | Parts of a key the server makes. | Parts of an existing key. |
| Validate of a certificate in the request | Held that a self-signed certificate made for the check, which no authority the server knows signed, must be Valid. Whom a server trusts is its policy (2.1, 6.1.57). By hand: this server holds Valid, by value and by identifier, what its Local CA signed, and that authority itself. | If the self-signed one is not Valid, a certificate the server issued, read with *Get* and sent by value, with a note. |
| Key Value Present, Key Value Location | Read after *Create*. KMIP has the server set Key Value Present when a key is registered without its Key Value, and lets the client say then where it is (2.1, 4.28, 4.27). | *Register* of a key without its Key Value, with a Key Value Location: Key Value Present is false and the location is the one sent. |

All run again against Eviden KMS (formerly Cosmian KMS) 5.30.0.

From giving each row that does not pass its comment, on 8.54.9, fixed on
2026-12-12 and run again:

| Check | What it did | What it does now |
|---|---|---|
| Certify Counter | Read it on the private key, which KMIP 3.0 (4.13.1) does not give it. | Reads it on the public key. The server does not return it there either (E20). |
| Link of a certificate the server issued | Accepted a certificate of a PKCS#10 request, whose key is no object of the server, so there is nothing to link to (KMIP 2.1, 6.1.7). | Asks a certificate of a public key the server holds; this server refuses to certify one. |
| RSA-OAEP with AES-128-GCM | Tried a scheme of Eviden KMS, not of KMIP, on every server. | Only with `--vendor cosmian`. |

On 2026-12-16 many checks became stricter, as some passed without proof, and
the whole verification was run again. Of those that had passed, only one does
not any more: *Rotate Latest*, *not true on the key that was replaced* (E24).
That run found two more defects of the verifications:

| Check | What it did | What it does now |
|---|---|---|
| The checks of crypto-agility that rotate, migrate or encrypt again | What they encrypt first asked for no IV, and this server then refuses (`missing-IV/Counter/Nonce`), so the rest was not tried. | They ask for a *Random IV*. |
| The clean-up at the end of a run | Left archived objects, which cannot be destroyed until *Recover*, and said that some already destroyed were left. | *Recover*, then *Destroy*. *Item Not Found* means destroyed. |

### What was left on the server

Every run destroys what it made, but the keys of *Import*, which this server
does not let anybody destroy over KMIP (E7): six for each full run since
2026-12-16, harmless test keys. KMIP has no operation that erases
the record of a destroyed object, so the server keeps those records.

<!-- The list below is copied from the report by `cargo xtask server-pages`. -->

## Every check

One line per check: what was sent and, when the check noted something, what the server answered. "pass" without more means every configuration passed the standard way.

### Operations by KMIP version

- <a id="check-1-activate"></a>**Activate**
    - *a Pre-Active key*: pass. Sent: Create; Activate; Get Attributes (State).
- <a id="check-1-add-attribute"></a>**Add Attribute**
    - *a single-valued attribute not yet set*: pass. Sent: Create; Add Attribute (Comment); Get Attributes (Comment).
    - *another instance of a multi-valued attribute*: pass. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes (Name).
- <a id="check-1-adjust-attribute"></a>**Adjust Attribute**
    - *increment an Interval*. Sent: Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes.
        - every configuration: server refuses Adjust Attribute: Permission Denied: DENIED
- <a id="check-1-archive"></a>**Archive**
    - *a key*: pass. Sent: Create; Archive.
- <a id="check-1-cancel"></a>**Cancel**
    - *an unknown Asynchronous Correlation Value*: pass. Sent: Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - noted: the server says the value is not one of its own, as KMIP has it say
- <a id="check-1-certify"></a>**Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get of the certificate and of the public key; compare the subject and the key.
        - every configuration: server refuses Certify: Permission Denied: DENIED
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; the subject and the public key are those of the request; verify the signature with the issuer's certificate.
        - every configuration: server refuses Certify: Permission Denied: DENIED
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *a PKCS#10 certificate request, signed by an authority of the server*: pass. Sent: Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject and the public key are those of the request.
        - noted: subject: [countryName = "ES", organizationName = "KMIPKit interoperability", commonName = "\<name\>"]
        - noted: issuer: [countryName = "US", stateOrProvinceName = "CA", localityName = "Campbell", organizationName = "Organization", organizationalUnitName = "Information Security", commonName = "KMIPKit Test CA", emailAddress = "infosec@organization.com"]
- <a id="check-1-check"></a>**Check**
    - *Cryptographic Usage Mask*: pass. Sent: Create (Encrypt\|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, or return a mask and no Unique Identifier).
        - noted: Check (Sign) refused with Incompatible Cryptographic Usage Mask
- <a id="check-1-create"></a>**Create**
    - *AES-256 symmetric key*: pass. Sent: Create (Symmetric Key, AES, 256, Encrypt\|Decrypt, Name); Get; Get Attributes (State).
- <a id="check-1-create-credential"></a>**Create Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
    - *a certificate*. Sent: Create Credential (Certificate: X.509); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- <a id="check-1-create-group"></a>**Create Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: DENIED
- <a id="check-1-create-key-pair"></a>**Create Key Pair**
    - *RSA-2048*: pass. Sent: Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link).
- <a id="check-1-create-split-key"></a>**Create Split Key**
    - *a new key, XOR*. Sent: Create Split Key (3 parts, threshold 3, XOR, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Invalid Message: NO_BYTES
    - *an existing key, XOR*: pass. Sent: Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); Get Attributes of each part (Object Type).
    - *a new key, Polynomial Sharing GF(2^8)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^8), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Invalid Message: NO_BYTES
    - *a new key, Polynomial Sharing GF(2^16)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^16), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: UNSUPPORTED_METHOD:POLYNOMIAL_SHARING_GF2_16
    - *a new key, Polynomial Sharing Prime Field*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing Prime Field, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: UNSUPPORTED_METHOD:POLYNOMIAL_SHARING_PRIME_FIELD
- <a id="check-1-create-user"></a>**Create User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- <a id="check-1-deactivate"></a>**Deactivate**
    - *an Active key*. Sent: Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State).
        - KMIP 2.0, every transport: not in this version: Deactivate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Deactivate: Permission Denied: DENIED
- <a id="check-1-decapsulate"></a>**Decapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate; Decapsulate with the private key; Get both Secret Data, which must be two objects with the same secret.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate; Decapsulate with the private key; Get both Secret Data, which must be two objects with the same secret.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Encapsulate: Feature Not Supported: NOT_SUPPORTED
- <a id="check-1-decrypt"></a>**Decrypt**
    - *AES-256-GCM, encrypted here*: pass. Sent: Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag).
- <a id="check-1-delegated-login"></a>**Delegated Login**
    - *rights over one operation*. Sent: Delegated Login (Rights: Operations [Get]).
        - every configuration: server refuses Delegated Login: Permission Denied: RIGHTS:0:0:0:Operation_Get:
- <a id="check-1-delete-attribute"></a>**Delete Attribute**
    - *by Attribute Reference*: pass. Sent: Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute Reference: Comment); Get Attributes.
    - *by Current Attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute (Current Attribute: the second Name); Get Attributes.
        - every configuration: server refuses Delete Attribute: Item Not Found: NOT_FOUND
- <a id="check-1-derive-key"></a>**Derive Key**
    - *PBKDF2 with HMAC-SHA256*: pass. Sent: Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL.
- <a id="check-1-destroy"></a>**Destroy**
    - *a Pre-Active key*: pass. Sent: Create; Get; Destroy; Get (must fail); Get Attributes (State).
        - noted: Get after Destroy: Object Destroyed
    - *an Active key is refused*: pass. Sent: Create; Activate; Destroy (must fail).
        - noted: refused with Wrong Key Lifecycle State
- <a id="check-1-discover-versions"></a>**Discover Versions**
    - *without a list*: pass. Sent: Discover Versions with no Protocol Version.
        - noted: versions: 3.0, 2.1, 2.0, 1.4, 1.3, 1.2, 1.1, 1.0
    - *with the client's list*: pass. Sent: Discover Versions with Protocol Version 3.0, 2.1, 2.0.
- <a id="check-1-encapsulate"></a>**Encapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate with the public key (1088 bytes of Data); Get the new Secret Data.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate with the public key (256 bytes of Data); Get the new Secret Data.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Encapsulate: Feature Not Supported: NOT_SUPPORTED
- <a id="check-1-encrypt"></a>**Encrypt**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
- <a id="check-1-export"></a>**Export**
    - *a symmetric key with its attributes, as the library reads it*: pass. Sent: Register (AES-256); Activate; Export.
    - *a symmetric key with its attributes, accepting a Text String as Short Unique Identifier*: pass. Sent: Register (AES-256); Activate; Export.
- <a id="check-1-get"></a>**Get**
    - *a Deactivated key*: pass. Sent: Create; Activate; Revoke (Cessation of Operation); Get.
    - *a Compromised key*: pass. Sent: Create; Activate; Revoke (Key Compromise); Get.
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- <a id="check-1-get-attribute-list"></a>**Get Attribute List**
    - *a symmetric key*: pass. Sent: Create; Get Attribute List.
        - noted: attributes: Unique Identifier, Object Type, Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Key Format Type, Extractable, Fresh, Initial Date, Last Change Date, Lease Time, Name, Never Extractable, Original Creation Date, Protection Storage Mask, Random Number Generator, Sensitive, Short Unique Identifier, State, y:OWNER
        - noted: attributes: Unique Identifier, Object Type, Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Key Format Type, Extractable, Fresh, Initial Date, Last Change Date, Lease Time, Name, Never Extractable, Object Class, Original Creation Date, Protection Storage Mask, Random Number Generator, Sensitive, Short Unique Identifier, State, y:OWNER
- <a id="check-1-get-attributes"></a>**Get Attributes**
    - *named attributes*: pass. Sent: Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Name, Object Type).
    - *all attributes, as the library reads them*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Unique Identifier, Object Type, Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Key Format Type, Extractable, Fresh, Initial Date, Last Change Date, Lease Time, Name, Never Extractable, Original Creation Date, Protection Storage Mask, Random Number Generator, Sensitive, Short Unique Identifier, State, Attribute
        - noted: attributes: Unique Identifier, Object Type, Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Key Format Type, Extractable, Fresh, Initial Date, Last Change Date, Lease Time, Name, Never Extractable, Object Class, Original Creation Date, Protection Storage Mask, Random Number Generator, Sensitive, Short Unique Identifier, State, Attribute
    - *all attributes, accepting a Text String as Short Unique Identifier*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Unique Identifier, Object Type, Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Key Format Type, Extractable, Fresh, Initial Date, Last Change Date, Lease Time, Name, Never Extractable, Original Creation Date, Protection Storage Mask, Random Number Generator, Sensitive, Short Unique Identifier, State, Attribute
        - noted: attributes: Unique Identifier, Object Type, Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Key Format Type, Extractable, Fresh, Initial Date, Last Change Date, Lease Time, Name, Never Extractable, Object Class, Original Creation Date, Protection Storage Mask, Random Number Generator, Sensitive, Short Unique Identifier, State, Attribute
- <a id="check-1-get-constraints"></a>**Get Constraints**
    - *with no constraints set by the client*. Sent: Get Constraints.
        - KMIP 2.0, every transport: not in this version: Operation Get Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- <a id="check-1-get-usage-allocation"></a>**Get Usage Allocation**
    - *a key with Usage Limits*: pass. Sent: Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10).
- <a id="check-1-hash"></a>**Hash**
    - *SHA-256*: pass. Sent: Hash (SHA-256); compare with OpenSSL.
- <a id="check-1-import"></a>**Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - every configuration: wrong result: Import stored the object as \<id\> instead of \<name\>
        - noted: the standard way: wrong result: Import stored the object as \<id\> instead of \<name\>
    - *Replace Existing*. Sent: Import (new identifier); Import again with Replace Existing and other material; Get.
        - every configuration: wrong result: Import over an existing identifier without Replace Existing succeeded
    - *a Deactivated key of another server, with its dates*: pass. Sent: Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation Date; Alternative Name); Get Attributes.
- <a id="check-1-interop"></a>**Interop**
    - *Begin*: pass. Sent: Interop (Begin, an identifier).
- <a id="check-1-join-split-key"></a>**Join Split Key**
    - *the threshold of the parts of an existing key, XOR*: pass. Sent: Register (AES-256); Create Split Key (of that key, 3 parts, threshold 3, XOR); Join Split Key (3 parts); Get; compare.
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^8)*: pass. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^8)); Join Split Key (3 parts); Get; compare.
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: UNSUPPORTED_METHOD:POLYNOMIAL_SHARING_GF2_16
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: UNSUPPORTED_METHOD:POLYNOMIAL_SHARING_PRIME_FIELD
- <a id="check-1-locate"></a>**Locate**
    - *by Name*: pass. Sent: Create with a Name; Locate (Name).
    - *by several attributes*: pass. Sent: Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); Locate (Name and another value of each of the other three in turn, which must find nothing).
    - *Maximum Items and Offset Items*: pass. Sent: Create three keys with one Application Specific Information; Locate (the attribute) with Maximum Items 2, then Offset Items 2.
        - noted: Located Items: None
    - *without Maximum Items: the server's own limit, and Offset Items past it*: pass. Sent: Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate again with Offset Items.
        - noted: 100 identifiers, without Located Items: a limit of the server cannot be seen
    - *by State*: pass. Sent: Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active).
    - *by Activation Date*: pass. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Create another without it; Locate (the attribute).
    - *by Alternative Name*: pass. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
    - *by Application Specific Information*: pass. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Create another without it; Locate (the attribute).
    - *by Comment*: pass. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Create another without it; Locate (the attribute).
    - *by Contact Information*: pass. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Create another without it; Locate (the attribute).
    - *by Cryptographic Parameters*: pass. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Create another without it; Locate (the attribute).
    - *by Cryptographic Usage Mask*: pass. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Create another without it; Locate (the attribute).
    - *by Deactivation Date*: pass. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Create another without it; Locate (the attribute).
    - *by Description*: pass. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Create another without it; Locate (the attribute).
    - *by Extractable*: pass. Sent: Create (AES-256, the attribute Extractable(false)); Create another without it; Locate (the attribute).
    - *by Link*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
    - *by NIST Key Type*: pass. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Create another without it; Locate (the attribute).
    - *by Object Group*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Object Group does not exist in KMIP 3.0
    - *by PKCS#12 Friendly Name*: pass. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Create another without it; Locate (the attribute).
    - *by Process Start Date*: pass. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Create another without it; Locate (the attribute).
    - *by Protect Stop Date*: pass. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Create another without it; Locate (the attribute).
    - *by Protection Level*: pass. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Create another without it; Locate (the attribute).
    - *by Protection Period*: pass. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Create another without it; Locate (the attribute).
    - *by Protection Storage Mask*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Protection Storage Unavailable: KERR4048:ProtectionStorageMask:Unavailable
    - *by Quantum Safe*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: General Failure: KERR4049:QuantumSafe:Unavailable
    - *by Rotate Automatic*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *by Rotate Interval*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *by Rotate Name*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *by Sensitive*: pass. Sent: Create (AES-256, the attribute Sensitive(true)); Create another without it; Locate (the attribute).
    - *by Usage Limits*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Vendor Attribute*: pass. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Create another without it; Locate (the attribute).
- <a id="check-1-log"></a>**Log**
    - *a message*: pass. Sent: Log with a Log Message.
- <a id="check-1-login"></a>**Login**
    - *a ticket that authenticates later requests*: pass. Sent: Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); Create with the Ticket as the only Credential.
        - noted: the server also does it without a Credential (it knows the client by its TLS certificate, or asks for none): that it reads the ticket is not proved
        - noted: ticket of 36 bytes
- <a id="check-1-logout"></a>**Logout**
    - *the ticket stops working*: pass. Sent: Login; Create with the Ticket as the only Credential; Logout (Ticket); the same Create (must fail).
        - noted: after Logout the ticket is refused with Invalid Ticket
- <a id="check-1-mac"></a>**MAC**
    - *HMAC-SHA256*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
- <a id="check-1-mac-verify"></a>**MAC Verify**
    - *HMAC-SHA256, computed here*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data).
- <a id="check-1-modify-attribute"></a>**Modify Attribute**
    - *a single-valued attribute*: pass. Sent: Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes.
    - *one instance of a multi-valued attribute*: pass. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute (Current Attribute: the first Name, New Attribute: a third Name); Get Attributes.
- <a id="check-1-notify"></a>**Notify**
    - *sent by the client*: pass. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
- <a id="check-1-obliterate"></a>**Obliterate**
    - *a Pre-Active key*. Sent: Create; Obliterate; Get Attributes (State), which must not find the object.
        - KMIP 2.0, every transport: not in this version: Obliterate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Obliterate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Obliterate: Permission Denied: DENIED
- <a id="check-1-obtain-lease"></a>**Obtain Lease**
    - *a key*: pass. Sent: Create; Obtain Lease.
- <a id="check-1-pkcs11"></a>**PKCS#11**
    - *C_Initialize*. Sent: PKCS#11 (Function 1, C_Initialize).
        - every configuration: server refuses PKCS#11: Feature Not Supported: NOT_SUPPORTED
- <a id="check-1-ping"></a>**Ping**
    - *plain*. Sent: Ping.
        - KMIP 2.0, every transport: not in this version: Operation Ping does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- <a id="check-1-poll"></a>**Poll**
    - *an unknown Asynchronous Correlation Value*: pass. Sent: Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - noted: the server says the value is not one of its own, as KMIP has it say
- <a id="check-1-process"></a>**Process**
    - *an unknown Asynchronous Correlation Value*. Sent: Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - KMIP 2.0, every transport: not in this version: Operation Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
        - noted: the server says the value is not one of its own, as KMIP has it say
    - *a pending Create*. Sent: Create (Asynchronous Indicator Mandatory); Process; Poll, whose answer must be that of the Create, and not Operation Pending.
        - KMIP 2.0, every transport: not in this version: Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- <a id="check-1-put"></a>**Put**
    - *sent by the client*: pass. Sent: Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request.
- <a id="check-1-query"></a>**Query**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout
        - noted: object types: Certificate, Symmetric Key, Secret Data, Public Key, Private Key, Opaque Object, Split Key, PGP Key, Certificate Request
        - noted: vendor: Some("Utimaco Inc.")
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout, Query Asynchronous Requests, Set Constraints, Get Constraints, Process, Ping
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout, Query Asynchronous Requests, Set Constraints, Get Constraints, Process, Ping, Obliterate, Deactivate, Create User, Create Group, Create Credential
        - noted: object types: Certificate, Symmetric Key, Secret Data, Public Key, Private Key, Opaque Object, Split Key, Certificate Request, Device Credential, Group, User, Hashed Password Credential, Password Credential, One Time Password Credential
    - *Query Application Namespaces*: pass. Sent: Query with Query Application Namespaces.
    - *Query Extension List*: pass. Sent: Query with Query Extension List.
    - *Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
    - *Query Attestation Types*: pass. Sent: Query with Query Attestation Types.
    - *Query RNGs*: pass. Sent: Query with Query RNGs.
    - *Query Validations*: pass. Sent: Query with Query Validations.
    - *Query Profiles*: pass. Sent: Query with Query Profiles.
    - *Query Capabilities*: pass. Sent: Query with Query Capabilities.
    - *Query Client Registration Methods*: pass. Sent: Query with Query Client Registration Methods.
    - *Query Defaults Information*: pass. Sent: Query with Query Defaults Information.
    - *Query Storage Protection Masks*: pass. Sent: Query with Query Storage Protection Masks.
    - *Query Credential Information*. Sent: Query with Query Credential Information.
        - KMIP 2.0, every transport: not in this version: Query Credential Information does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Query Credential Information does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- <a id="check-1-query-asynchronous-requests"></a>**Query Asynchronous Requests**
    - *all requests*. Sent: Query Asynchronous Requests with no filter.
        - KMIP 2.0, every transport: not in this version: Operation Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *a pending Create is listed*. Sent: Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation Value); Poll, whose answer must be that of the Create.
        - KMIP 2.0, every transport: not in this version: Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- <a id="check-1-rng-retrieve"></a>**RNG Retrieve**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- <a id="check-1-rng-seed"></a>**RNG Seed**
    - *32 bytes*: pass. Sent: RNG Seed (Data: 32 bytes).
        - noted: Data Length in the response: 32
- <a id="check-1-re-provision"></a>**Re-Provision**
    - *with a certificate request*. Sent: Re-Provision (Certificate Request: PKCS#10).
        - every configuration: server refuses Re-Provision: Feature Not Supported: NOT_SUPPORTED
- <a id="check-1-re-certify"></a>**Re-certify**
    - *a certificate the server issued*: pass. Sent: Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get (another certificate with the same subject and public key, or the request's); Get Attributes (Link).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server renews the certificate with its request sent again
        - noted: subject: [countryName = "ES", organizationName = "KMIPKit interoperability", commonName = "\<name\>"]
- <a id="check-1-re-key"></a>**Re-key**
    - *an Active AES key*: pass. Sent: Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both.
        - noted: State of the old key: Active
    - *with an Offset*: pass. Sent: Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, Activation Date).
        - noted: State of the new key: Pre-Active
- <a id="check-1-re-key-key-pair"></a>**Re-key Key Pair**
    - *an Active RSA-2048 pair*: pass. Sent: Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old private keys.
- <a id="check-1-recover"></a>**Recover**
    - *a key*: pass. Sent: Create; Archive; Recover; Get.
- <a id="check-1-register"></a>**Register**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
    - *a key of another server, with its dates and an Alternative Name*: pass. Sent: Register (AES-256; Activation Date in the past, Original Creation Date, Alternative Name); Get Attributes; Locate (Alternative Name).
- <a id="check-1-revoke"></a>**Revoke**
    - *Cessation of Operation*: pass. Sent: Create; Activate; Revoke (Cessation of Operation); Get Attributes (State).
    - *Key Compromise with a Compromise Occurrence Date*: pass. Sent: Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (State).
- <a id="check-1-set-attribute"></a>**Set Attribute**
    - *replace the value of an attribute*: pass. Sent: Create; Set Attribute (Description) twice; Get Attributes (Description).
- <a id="check-1-set-constraints"></a>**Set Constraints**
    - *a constraint every object of this suite satisfies, then none*. Sent: Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; Set Constraints (none, or else empty); Get Constraints.
        - KMIP 2.0, every transport: not in this version: Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- <a id="check-1-set-defaults"></a>**Set Defaults**
    - *a default Cryptographic Length for symmetric keys*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (none).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *Query Defaults Information returns them*. Sent: Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (none).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- <a id="check-1-set-endpoint-role"></a>**Set Endpoint Role**
    - *the client asks to be the server*. Sent: Set Endpoint Role (Server).
        - every configuration: server refuses Set Endpoint Role: Permission Denied: DENIED
- <a id="check-1-sign"></a>**Sign**
    - *RSA-2048, RSASSA-PSS with SHA-256*: pass. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
- <a id="check-1-signature-verify"></a>**Signature Verify**
    - *RSA-2048, RSASSA-PSS with SHA-256, signed here*: pass. Sent: Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then altered data).
- <a id="check-1-validate"></a>**Validate**
    - *a certificate in the request*: pass. Sent: Validate (Certificate: self-signed, made here, or else one the server issued); Validate of the same with its signature altered (must not be Valid).
        - noted: Validity Indicator: Invalid
        - noted: the server does not hold valid a self-signed certificate it does not know, which KMIP leaves to its policy: the certificate sent is one the server issued, read with Get
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: Validity Indicator: Valid
    - *a certificate on the server*: pass. Sent: Certify; Validate (Unique Identifier); Get; Register the certificate with its signature altered; Validate (its Unique Identifier; must not be Valid).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: Validity Indicator: Valid
        - noted: Validity Indicator: Invalid
### Messages: batches and the Asynchronous Indicator

- <a id="check-2-batch-several-operations-in-one-message"></a>**Batch: several operations in one message**
    - *Create, Create and Query*: pass. Sent: One message with Create (AES-256), Create (AES-128) and Query (Query Operations); then Get of each key.
- <a id="check-2-batch-id-placeholder"></a>**Batch: ID Placeholder**
    - *written as the Unique Identifier Enumeration value ID Placeholder*: pass. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes (State).
    - *by leaving the Unique Identifier out*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes (State).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: KMIP 3.0 requires the Unique Identifier
- <a id="check-2-batch-error-continuation-option-stop-and-the-default"></a>**Batch Error Continuation Option: Stop (and the default)**
    - *no Batch Error Continuation Option*: pass. Sent: One message with Create, Get of an object that does not exist, and Create; then Get Attributes of the first key and Locate (the Name of the second, which must find nothing).
        - noted: the request after the failure: no answer (not performed)
    - *Stop*: pass. Sent: One message with Create, Get of an object that does not exist, and Create; then Get Attributes of the first key and Locate (the Name of the second, which must find nothing).
        - noted: the request after the failure: no answer (not performed)
- <a id="check-2-batch-error-continuation-option-continue"></a>**Batch Error Continuation Option: Continue**
    - *a failure in the middle*: pass. Sent: One message (Continue) with Create, Get of an object that does not exist, and Create; then Get Attributes of both keys.
- <a id="check-2-batch-error-continuation-option-undo"></a>**Batch Error Continuation Option: Undo**
    - *a failure after a Create*: pass. Sent: One message (Undo) with Create and Get of an object that does not exist; then Locate (the Name of the key).
        - noted: the Create that was undone: Operation Undone
- <a id="check-2-asynchronous-indicator-prohibited"></a>**Asynchronous Indicator: Prohibited**
    - *on a Create*: pass. Sent: Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, Poll, whose answer must be that of the Create, and Locate (the Name).
        - noted: the server's answer: Success
- <a id="check-2-asynchronous-indicator-optional"></a>**Asynchronous Indicator: Optional**
    - *on a Create*: pass. Sent: Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, Poll, whose answer must be that of the Create, and Locate (the Name).
        - noted: the server's answer: Operation Pending
- <a id="check-2-asynchronous-indicator-mandatory"></a>**Asynchronous Indicator: Mandatory**
    - *on a Create*: pass. Sent: Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, Poll, whose answer must be that of the Create, and Locate (the Name).
        - noted: the server's answer: Operation Pending
### Connection: TLS and the network

- <a id="check-3-tls-12"></a>**TLS 1.2**
    - *nothing newer offered*: pass. Sent: Query (Server Information), offering TLS 1.2 at most.
- <a id="check-3-tls-13"></a>**TLS 1.3**
    - *nothing older accepted*. Sent: Query (Server Information), accepting TLS 1.3 only.
        - every configuration: transport error at connect as the check asks: KMIPKit: the TLS handshake failed: the other end refused it (tlsv1 alert protocol version)
- <a id="check-3-tls-13-with-x25519mlkem768"></a>**TLS 1.3 with X25519MLKEM768**
    - *the hybrid post-quantum group alone*. Sent: Query (Server Information), offering TLS 1.3 and the key exchange group X25519MLKEM768 only.
        - every configuration: transport error at connect as the check asks: KMIPKit: the TLS handshake failed: the other end refused it (tlsv1 alert protocol version)
- <a id="check-3-ipv6"></a>**IPv6**: nothing tried.
### Managed objects

- <a id="check-4-certificate"></a>**Certificate**
    - *Register and Get*: pass. Sent: Register (Certificate, X.509 DER); Get.
- <a id="check-4-certificate-request"></a>**Certificate Request**
    - *Register and Get*: pass. Sent: Register (Certificate Request, PKCS#10 DER); Get.
- <a id="check-4-symmetric-key"></a>**Symmetric Key**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES-256); Get.
    - *Register and Get*: pass. Sent: Register (Symmetric Key, Raw); Get.
- <a id="check-4-public-key"></a>**Public Key**
    - *Create Key Pair and Get*: pass. Sent: Create Key Pair (RSA 2048); Get the private key.
    - *Register and Get*: pass. Sent: Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get.
- <a id="check-4-private-key"></a>**Private Key**
    - *Create Key Pair and Get*: pass. Sent: Create Key Pair (RSA 2048); Get the private key.
    - *Register and Get*: pass. Sent: Register (Private Key, RSA 2048, PKCS#8); Get.
- <a id="check-4-split-key"></a>**Split Key**
    - *Get a part that Create Split Key made*: pass. Sent: Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part.
    - *Register and Get*: pass. Sent: Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get.
- <a id="check-4-secret-data"></a>**Secret Data**
    - *Register and Get*: pass. Sent: Register (Secret Data, Password, Raw); Get.
    - *Create and Get*: pass. Sent: Create (Secret Data, Cryptographic Length 256); Get.
- <a id="check-4-opaque-object"></a>**Opaque Object**
    - *Register and Get*: pass. Sent: Register (Opaque Object, a vendor Opaque Data Type); Get.
- <a id="check-4-pgp-key"></a>**PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - every configuration: server refuses Create: Feature Not Supported: OBJECT_TYPE must be SYMMETRIC_KEY or SECRET_DATA
    - *Register a key block made here*: pass. Sent: Register (PGP Key, version 4, Raw key block with arbitrary bytes).
- <a id="check-4-user"></a>**User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- <a id="check-4-group"></a>**Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: DENIED
- <a id="check-4-password-credential"></a>**Password Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- <a id="check-4-device-credential"></a>**Device Credential**
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- <a id="check-4-one-time-password-credential"></a>**One Time Password Credential**
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- <a id="check-4-hashed-password-credential"></a>**Hashed Password Credential**
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
### Base objects

- <a id="check-5-attribute"></a>**Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
- <a id="check-5-credential"></a>**Credential**
    - *a ticket that authenticates later requests*: pass. Sent: Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); Create with the Ticket as the only Credential.
        - noted: the server also does it without a Credential (it knows the client by its TLS certificate, or asks for none): that it reads the ticket is not proved
        - noted: ticket of 36 bytes
    - *Username and Password in the request header*. Sent: Query with a Credential (Username and Password).
        - every configuration: server refuses Query: Permission Denied: DENIED
    - *Device in the request header*. Sent: Query with a Credential (Device: serial number, password, device, network, machine and media identifiers).
        - every configuration: server refuses Query: Permission Denied: DENIED
    - *none in the request header*: pass. Sent: Query (Server Information) without a Credential, even if --username gives one.
        - noted: no request of this run has a Credential (no --username)
- <a id="check-5-key-block"></a>**Key Block**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- <a id="check-5-key-value"></a>**Key Value**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- <a id="check-5-key-wrapping-data"></a>**Key Wrapping Data**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
- <a id="check-5-key-wrapping-specification"></a>**Key Wrapping Specification**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
- <a id="check-5-server-information"></a>**Server Information**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout
        - noted: object types: Certificate, Symmetric Key, Secret Data, Public Key, Private Key, Opaque Object, Split Key, PGP Key, Certificate Request
        - noted: vendor: Some("Utimaco Inc.")
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout, Query Asynchronous Requests, Set Constraints, Get Constraints, Process, Ping
        - noted: operations: Query, Locate, Destroy, Get, Create, Register, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Activate, Revoke, Poll, Cancel, Check, Get Usage Allocation, Create Key Pair, Re-key, Archive, Recover, Obtain Lease, Re-key Key Pair, Certify, Re-certify, Discover Versions, Notify, Put, RNG Retrieve, RNG Seed, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Create Split Key, Join Split Key, Derive Key, Validate, Import, Export, Log, Interop, Set Endpoint Role, Set Attribute, Adjust Attribute, Login, Logout, Query Asynchronous Requests, Set Constraints, Get Constraints, Process, Ping, Obliterate, Deactivate, Create User, Create Group, Create Credential
        - noted: object types: Certificate, Symmetric Key, Secret Data, Public Key, Private Key, Opaque Object, Split Key, Certificate Request, Device Credential, Group, User, Hashed Password Credential, Password Credential, One Time Password Credential
- <a id="check-5-extension-information"></a>**Extension Information**
    - *returned by Query Extension List*: pass. Sent: Query with Query Extension List.
    - *returned by Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
- <a id="check-5-data"></a>**Data**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
- <a id="check-5-data-length"></a>**Data Length**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- <a id="check-5-signature-data"></a>**Signature Data**
    - *RSA-2048, RSASSA-PSS with SHA-256*: pass. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
- <a id="check-5-mac-data"></a>**MAC Data**
    - *HMAC-SHA256*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
- <a id="check-5-nonce"></a>**Nonce**
    - *IV/Counter/Nonce given by the client*: pass. Sent: Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL.
- <a id="check-5-correlation-value"></a>**Correlation Value**
    - *Hash in three parts*: pass. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
    - *MAC in three parts*: pass. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
    - *Encrypt and Decrypt in parts (AES-256-CBC)*: pass. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
- <a id="check-5-init-indicator"></a>**Init Indicator**
    - *Hash in three parts*: pass. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
    - *MAC in three parts*: pass. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
    - *Encrypt and Decrypt in parts (AES-256-CBC)*: pass. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
- <a id="check-5-final-indicator"></a>**Final Indicator**
    - *Hash in three parts*: pass. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
    - *MAC in three parts*: pass. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
    - *Encrypt and Decrypt in parts (AES-256-CBC)*: pass. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
- <a id="check-5-rng-parameters"></a>**RNG Parameters**
    - *returned by Query RNGs*: pass. Sent: Query with Query RNGs.
- <a id="check-5-profile-information"></a>**Profile Information**
    - *returned by Query Profiles*: pass. Sent: Query with Query Profiles.
- <a id="check-5-validation-information"></a>**Validation Information**
    - *returned by Query Validations*. Sent: Query with Query Validations.
        - every configuration: wrong result: the response has no Validation Information
- <a id="check-5-capability-information"></a>**Capability Information**
    - *returned by Query Capabilities*: pass. Sent: Query with Query Capabilities.
- <a id="check-5-authenticated-encryption-additional-data"></a>**Authenticated Encryption Additional Data**
    - *AES-GCM with additional data*. Sent: Register (AES-256); Encrypt (AES, GCM, Additional Data); open with OpenSSL; Decrypt with the same Additional Data, then with other (must fail).
        - every configuration: server refuses Encrypt: Invalid Message: missing-IV/Counter/Nonce
- <a id="check-5-authenticated-encryption-tag"></a>**Authenticated Encryption Tag**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
### Transparent key structures

- <a id="check-6-symmetric-key"></a>**Symmetric Key**
    - *Register in this structure, Get in it and in Raw*: pass. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key Format Type Transparent Symmetric Key).
    - *Get a key the server generated*: pass. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
- <a id="check-6-dsa-private-key"></a>**DSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
- <a id="check-6-dsa-public-key"></a>**DSA Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
- <a id="check-6-rsa-private-key"></a>**RSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
    - *Get a key the server generated*: pass. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
- <a id="check-6-rsa-public-key"></a>**RSA Public Key**
    - *Get a key the server generated*: pass. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
- <a id="check-6-dh-private-key"></a>**DH Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get.
- <a id="check-6-dh-public-key"></a>**DH Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get.
- <a id="check-6-ec-private-key"></a>**EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Register: General Failure: KERR4042:PARAM_PUB_KEY
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- <a id="check-6-ec-public-key"></a>**EC Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
### Key format types

- <a id="check-7-symmetric-key-raw"></a>**Symmetric Key: Raw**
    - *the default format of Get*: pass. Sent: Create (AES-256); Get without Key Format Type.
    - *Get and Export asking for the format*: pass. Sent: Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw).
- <a id="check-7-symmetric-key-transparent-symmetric-key"></a>**Symmetric Key: Transparent Symmetric Key**
    - *Register in this structure, Get in it and in Raw*: pass. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key Format Type Transparent Symmetric Key).
    - *Get a key the server generated*: pass. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
- <a id="check-7-symmetric-key-opaque"></a>**Symmetric Key: Opaque**
    - *Get asking for the format*: pass. Sent: Create (AES-256); Get (Key Format Type Opaque).
- <a id="check-7-secret-data-raw"></a>**Secret Data: Raw**
    - *the default format of Get*: pass. Sent: Register (Secret Data, Raw); Get without Key Format Type.
- <a id="check-7-secret-data-opaque"></a>**Secret Data: Opaque**
    - *Register in the format and Get*: pass. Sent: Register (Secret Data, Opaque key block); Get.
        - noted: returned as Opaque
- <a id="check-7-rsa-private-key-pkcs1"></a>**RSA Private Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected PKCS#1
    - *Get and Export asking for the format*: pass. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#1); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8).
- <a id="check-7-rsa-private-key-pkcs8"></a>**RSA Private Key: PKCS#8**
    - *Get and Export asking for the format*: pass. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8).
- <a id="check-7-rsa-private-key-transparent-rsa-private-key"></a>**RSA Private Key: Transparent RSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
    - *Get and Export asking for the format*: pass. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type Transparent RSA Private Key); Export (the same).
- <a id="check-7-rsa-public-key-pkcs1"></a>**RSA Public Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected PKCS#1
    - *Get and Export asking for the format*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#1); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, PKCS#1 RSAPublicKey); Get (PKCS#8).
- <a id="check-7-rsa-public-key-pkcs8"></a>**RSA Public Key: PKCS#8**
    - *Get and Export asking for the format*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
- <a id="check-7-rsa-public-key-transparent-rsa-public-key"></a>**RSA Public Key: Transparent RSA Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent RSA Public Key); Get (PKCS#8); Get (Transparent RSA Public Key).
    - *Get and Export asking for the format*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent RSA Public Key); Export (the same).
- <a id="check-7-rsa-public-key-x509"></a>**RSA Public Key: X.509**
    - *Get and Export asking for the format*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (PKCS#8).
- <a id="check-7-ec-private-key-transparent-ec-private-key"></a>**EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Register: General Failure: KERR4042:PARAM_PUB_KEY
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected Transparent EC Private Key
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type Transparent EC Private Key); Export (the same).
- <a id="check-7-ec-private-key-pkcs8"></a>**EC Private Key: PKCS#8**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (PKCS#8).
- <a id="check-7-ec-private-key-ecprivatekey"></a>**EC Private Key: ECPrivateKey**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type ECPrivateKey); Export (the same).
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
        - every configuration: server refuses Register: General Failure: FAILED
- <a id="check-7-ec-public-key-transparent-ec-public-key"></a>**EC Public Key: Transparent EC Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected Transparent EC Public Key
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent EC Public Key); Export (the same).
- <a id="check-7-ec-public-key-pkcs8"></a>**EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: server refuses Get: General Failure: KERR4042:INVALID-KEY_FORMAT
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (PKCS#8).
- <a id="check-7-ec-public-key-x509"></a>**EC Public Key: X.509**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (Transparent EC Public Key).
- <a id="check-7-dsa-private-key-transparent-dsa-private-key"></a>**DSA Private Key: Transparent DSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
- <a id="check-7-dsa-public-key-transparent-dsa-public-key"></a>**DSA Public Key: Transparent DSA Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
- <a id="check-7-certificate-x509"></a>**Certificate: X.509**
    - *Register and Get*: pass. Sent: Register (Certificate, X.509 DER); Get.
    - *Signature Verify with a registered certificate*. Sent: Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier (valid, then altered data).
        - every configuration: server refuses Signature Verify: General Failure: BAD_DATA
- <a id="check-7-certificate-request-pkcs10"></a>**Certificate Request: PKCS#10**
    - *Register and Get*: pass. Sent: Register (Certificate Request, PKCS#10 DER); Get.
- <a id="check-7-private-key-pkcs12"></a>**Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link); Get of the certificate it links to, which must be the one of the archive.
        - every configuration: server refuses Import: Feature Not Supported: NOT_SUPPORTED
- <a id="check-7-ml-kem-private-key-seed-private-key"></a>**ML-KEM Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: Seed Private Key).
        - KMIP 2.0, every transport: not in this version: Seed Private Key does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Seed Private Key does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- <a id="check-7-key-compression-type-ec-public-key-type-uncompressed"></a>**Key Compression Type: EC Public Key Type Uncompressed**
    - *Get asking for it*: pass. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed).
- <a id="check-7-key-compression-type-ec-public-key-type-x962-compressed-prime"></a>**Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
        - every configuration: wrong result: the point is not a compressed P-256 point
### Algorithms: symmetric key generation (Create)

- <a id="check-8-aes-128"></a>**AES-128**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aes-192"></a>**AES-192**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 192); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aes-256"></a>**AES-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aes-512-for-xts"></a>**AES-512 (for XTS)**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: General Failure: KERR4003:CryptographicLength Invalid
- <a id="check-8-chacha20-256"></a>**ChaCha20-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, ChaCha20, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-chacha20-poly1305-256"></a>**ChaCha20-Poly1305-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: NOT_SUPPORTED
- <a id="check-8-hmac-sha1"></a>**HMAC-SHA1**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute: NOT_FIPS_APPROVED
- <a id="check-8-hmac-sha224"></a>**HMAC-SHA224**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA224, 224); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-hmac-sha256"></a>**HMAC-SHA256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-hmac-sha384"></a>**HMAC-SHA384**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA384, 384); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-hmac-sha512"></a>**HMAC-SHA512**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-hmac-sha3-256"></a>**HMAC-SHA3-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA3-256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-hmac-sha3-512"></a>**HMAC-SHA3-512**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA3-512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-3des-168"></a>**3DES-168**
    - *Create and Get*. Sent: Create (Symmetric Key, 3DES, 168); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute: NOT_FIPS_APPROVED
- <a id="check-8-camellia-256"></a>**Camellia-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Camellia, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute: NOT_FIPS_APPROVED
- <a id="check-8-aria-256"></a>**ARIA-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, ARIA, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-sm4-128"></a>**SM4-128**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, SM4, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-twofish-256"></a>**Twofish-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Twofish, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute: NOT_FIPS_APPROVED
- <a id="check-8-secret-data-create"></a>**Secret Data (Create)**
    - *Create and Get*: pass. Sent: Create (Secret Data, Cryptographic Length 256); Get.
### Algorithms: key pairs (Create Key Pair)

- <a id="check-9-rsa-1024"></a>**RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: GENERATE_FAILED
- <a id="check-9-rsa-2048"></a>**RSA-2048**
    - *RSA*: pass. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
- <a id="check-9-rsa-3072"></a>**RSA-3072**
    - *RSA*: pass. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 3072); Get the public key (PKCS#8); Get Attributes (Link).
- <a id="check-9-rsa-4096"></a>**RSA-4096**
    - *RSA*: pass. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 4096); Get the public key (PKCS#8); Get Attributes (Link).
- <a id="check-9-ec-p-192"></a>**EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- <a id="check-9-ec-p-224"></a>**EC P-224**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- <a id="check-9-ec-p-256"></a>**EC P-256**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *ECDSA*. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *ECDH*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *EC, the curve implied by the length*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: GENERATE_FAILED
- <a id="check-9-ec-p-384"></a>**EC P-384**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- <a id="check-9-ec-p-521"></a>**EC P-521**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- <a id="check-9-ec-secp256k1"></a>**EC secp256k1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: KERR4035:EVP_PKEY_keygen
- <a id="check-9-ec-brainpoolp256r1"></a>**EC brainpoolP256r1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve BRAINPOOLP256R1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: General Failure: KERR4035:EVP_PKEY_keygen
- <a id="check-9-x25519"></a>**X25519**
    - *ECDH with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
- <a id="check-9-x448"></a>**X448**
    - *ECDH with CURVE448*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
- <a id="check-9-ed25519"></a>**Ed25519**
    - *Cryptographic Algorithm Ed25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED25519
    - *Cryptographic Algorithm Ed25519 with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED25519
- <a id="check-9-ed448"></a>**Ed448**
    - *Cryptographic Algorithm Ed448*. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED448
- <a id="check-9-dsa-2048"></a>**DSA-2048**
    - *DSA*. Sent: Create Key Pair (Cryptographic Algorithm DSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:DSA
- <a id="check-9-dh-2048"></a>**DH-2048**
    - *DH*. Sent: Create Key Pair (Cryptographic Algorithm DH, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:DH
- <a id="check-9-ml-kem-768"></a>**ML-KEM-768**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- <a id="check-9-ml-dsa-65"></a>**ML-DSA-65**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- <a id="check-9-slh-dsa-sha2-128s"></a>**SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
### Algorithms and modes: Encrypt and Decrypt

- <a id="check-10-aes-gcm"></a>**AES-GCM**
    - *AES-128*: pass. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-192*: pass. Sent: Register (AES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-cbc-pkcs5-padding"></a>**AES-CBC (PKCS#5 padding)**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-128*: pass. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, no Padding Method: the server pads (the standard gives no default)*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-cbc-no-padding"></a>**AES-CBC (no padding)**
    - *AES-256, Padding Method None*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method None, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-ecb"></a>**AES-ECB**
    - *AES-256, Padding Method None*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method None, IV/Counter/Nonce of 0 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, PKCS5*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method PKCS5, IV/Counter/Nonce of 0 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-ctr"></a>**AES-CTR**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CTR, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-cfb"></a>**AES-CFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: NOT_SUPPORTED
- <a id="check-10-aes-ofb"></a>**AES-OFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode OFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: NOT_SUPPORTED
- <a id="check-10-aes-ccm"></a>**AES-CCM**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: NOT_SUPPORTED
- <a id="check-10-aes-xts"></a>**AES-XTS**
    - *a 512-bit key*. Sent: Register (AES key of 512 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: General Failure: KERR4003:CryptographicLength Invalid
    - *a 256-bit key*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: NOT_SUPPORTED
- <a id="check-10-aes-gcm-siv"></a>**AES-GCM-SIV**: nothing tried.
- <a id="check-10-aes-key-wrap-rfc-3394-as-a-mode-of-encrypt"></a>**AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Message: missing-IV/Counter/Nonce
- <a id="check-10-aes-key-wrap-with-padding-rfc-5649-as-a-mode-of-encrypt"></a>**AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Message: missing-IV/Counter/Nonce
- <a id="check-10-chacha20-poly1305"></a>**ChaCha20-Poly1305**
    - *a ChaCha20-Poly1305 key*. Sent: Register (ChaCha20Poly1305 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: General Failure: FAILED
    - *a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: General Failure: FAILED
- <a id="check-10-chacha20"></a>**ChaCha20**
    - *a 12-byte nonce (RFC 8439)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Cryptographic Failure: CRYPTO
    - *an 8-byte nonce (the original ChaCha20)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Cryptographic Failure: CRYPTO
- <a id="check-10-3des-cbc"></a>**3DES-CBC**
    - *a 192-bit key, PKCS5*. Sent: Register (3DES key of 168 bits); Activate; Encrypt (Cryptographic Algorithm 3DES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
- <a id="check-10-rsa-oaep"></a>**RSA-OAEP**
    - *Hashing Algorithm SHA-1*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-256*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-384*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-512*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *SHA-256, with Mask Generator MGF1 and its Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
- <a id="check-10-rsa-pkcs1-v15"></a>**RSA PKCS#1 v1.5**
    - *Padding Method PKCS1 v1.5*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
- <a id="check-10-rsa-oaep-with-aes-128-gcm-hybrid"></a>**RSA-OAEP with AES-128-GCM (hybrid)**: nothing tried.
- <a id="check-10-ecies-nist-curves"></a>**ECIES (NIST curves)**
    - *P-256*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *P-384*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
    - *P-521*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- <a id="check-10-salsa-sealed-box-x25519"></a>**Salsa sealed box (X25519)**
    - *an X25519 pair*. Sent: Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
### Algorithms: Sign and Signature Verify

- <a id="check-11-rsassa-pss-sha-256"></a>**RSASSA-PSS, SHA-256**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Feature Not Supported: NOT_SUPPORTED
- <a id="check-11-rsassa-pss-sha-384"></a>**RSASSA-PSS, SHA-384**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-rsassa-pss-sha-512"></a>**RSASSA-PSS, SHA-512**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-rsa-pkcs1-v15-sha-1"></a>**RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Cryptographic Failure: CRYPTO
- <a id="check-11-rsa-pkcs1-v15-sha-256"></a>**RSA PKCS#1 v1.5, SHA-256**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-256 with RSA Encryption*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-rsa-pkcs1-v15-sha-384"></a>**RSA PKCS#1 v1.5, SHA-384**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-384 with RSA Encryption*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-rsa-pkcs1-v15-sha-512"></a>**RSA PKCS#1 v1.5, SHA-512**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-512 with RSA Encryption*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-ecdsa-p-256-sha-256"></a>**ECDSA P-256, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm ECDSA with SHA256*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *no Cryptographic Parameters*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Feature Not Supported: NOT_SUPPORTED
- <a id="check-11-ecdsa-p-384-sha-384"></a>**ECDSA P-384, SHA-384**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm ECDSA with SHA384*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-ecdsa-p-521-sha-512"></a>**ECDSA P-521, SHA-512**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm ECDSA with SHA512*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-ecdsa-secp256k1-sha-256"></a>**ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Register: General Failure: FAILED
- <a id="check-11-ed25519"></a>**Ed25519**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED25519
- <a id="check-11-ed448"></a>**Ed448**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED448
- <a id="check-11-digested-data-rsassa-pss-sha-256"></a>**Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: wrong result: OpenSSL does not accept the signature as one of the message with that digest
- <a id="check-11-digested-data-rsa-pkcs1-v15-sha-256"></a>**Digested Data (RSA PKCS#1 v1.5, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: wrong result: OpenSSL does not accept the signature as one of the message with that digest
- <a id="check-11-digested-data-ecdsa-p-256-sha-256"></a>**Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: wrong result: OpenSSL does not accept the signature as one of the message with that digest
- <a id="check-11-ml-dsa-65"></a>**ML-DSA-65**
    - *by name*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
    - *with a Context String*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context String (valid), then with another.
        - KMIP 2.0, every transport: not in this version: Context String does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Context String does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- <a id="check-11-jws-rs256"></a>**JWS: RS256**
    - *a pair the server generates*: pass. Sent: Create Key Pair; Activate; Get the public key; Sign (the parameters docs/jwt.md gives); verify with OpenSSL the signature as JWS writes it.
- <a id="check-11-jws-ps256"></a>**JWS: PS256**
    - *a pair the server generates*. Sent: Create Key Pair; Activate; Get the public key; Sign (the parameters docs/jwt.md gives); verify with OpenSSL the signature as JWS writes it.
        - every configuration: library error at Sign: the response cannot be read: KMIPKit: the server's answer does not match the request: the signature the KMS made with the key \`\<id\>\` is not one of PS256 of the public key: either they are not of the same pair, or the server signs in another way
        - noted: the standard way: library error at Sign: the response cannot be read: KMIPKit: the server's answer does not match the request: the signature the KMS made with the key \`\<id\>\` is not one of PS256 of the public key: either they are not of the same pair, or the server signs in another way
- <a id="check-11-jws-es256"></a>**JWS: ES256**
    - *a pair the server generates*. Sent: Create Key Pair; Activate; Get the public key; Sign (the parameters docs/jwt.md gives); verify with OpenSSL the signature as JWS writes it.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- <a id="check-11-jws-eddsa-ed25519"></a>**JWS: EdDSA (Ed25519)**
    - *a pair the server generates*. Sent: Create Key Pair; Activate; Get the public key; Sign (the parameters docs/jwt.md gives); verify with OpenSSL the signature as JWS writes it.
        - every configuration: server refuses Create Key Pair: Feature Not Supported: CRYPTOGRAPHIC_ALGORITHM not supported:ED25519
### Algorithms: MAC and MAC Verify

- <a id="check-12-hmac-md5"></a>**HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
- <a id="check-12-hmac-sha1"></a>**HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Attribute: NOT_FIPS_APPROVED
- <a id="check-12-hmac-sha224"></a>**HMAC-SHA224**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- <a id="check-12-hmac-sha256"></a>**HMAC-SHA256**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- <a id="check-12-hmac-sha384"></a>**HMAC-SHA384**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- <a id="check-12-hmac-sha512"></a>**HMAC-SHA512**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- <a id="check-12-hmac-sha3-224"></a>**HMAC-SHA3-224**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- <a id="check-12-hmac-sha3-256"></a>**HMAC-SHA3-256**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- <a id="check-12-hmac-sha3-384"></a>**HMAC-SHA3-384**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- <a id="check-12-hmac-sha3-512"></a>**HMAC-SHA3-512**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicParameters
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:CryptographicAlgorithm
- <a id="check-12-aes-cmac"></a>**AES-CMAC**
    - *AES-128*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Cryptographic Failure: CRYPTO
    - *AES-192*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Cryptographic Failure: CRYPTO
    - *AES-256*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Cryptographic Failure: CRYPTO
- <a id="check-12-aes-gmac"></a>**AES-GMAC**
    - *AES-256*. Sent: Register (AES-256 key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode GCM); check IV \|\| tag with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Feature Not Supported: NOT_SUPPORTED
### Algorithms: Hash

- <a id="check-13-md5"></a>**MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: KERR4044:UnsupportedDigest
- <a id="check-13-sha-1"></a>**SHA-1**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- <a id="check-13-sha-224"></a>**SHA-224**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- <a id="check-13-sha-256"></a>**SHA-256**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- <a id="check-13-sha-384"></a>**SHA-384**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- <a id="check-13-sha-512"></a>**SHA-512**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- <a id="check-13-sha-512224"></a>**SHA-512/224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: KERR4044:UnsupportedDigest
- <a id="check-13-sha-512256"></a>**SHA-512/256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: KERR4044:UnsupportedDigest
- <a id="check-13-sha3-224"></a>**SHA3-224**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- <a id="check-13-sha3-256"></a>**SHA3-256**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- <a id="check-13-sha3-384"></a>**SHA3-384**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- <a id="check-13-sha3-512"></a>**SHA3-512**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- <a id="check-13-ripemd-160"></a>**RIPEMD-160**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: KERR4044:UnsupportedDigest
### Algorithms: Derive Key

- <a id="check-14-pbkdf2-sha-1"></a>**PBKDF2, SHA-1**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- <a id="check-14-pbkdf2-sha-256"></a>**PBKDF2, SHA-256**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- <a id="check-14-pbkdf2-sha-512"></a>**PBKDF2, SHA-512**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- <a id="check-14-hkdf-sha-256"></a>**HKDF, SHA-256**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- <a id="check-14-hkdf-sha-512"></a>**HKDF, SHA-512**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- <a id="check-14-hash-sha-256"></a>**HASH, SHA-256**
    - *the hash of the base key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the first 16 bytes of SHA-256 of the key.
- <a id="check-14-hmac-sha-256"></a>**HMAC, SHA-256**
    - *HMAC of the Derivation Data under the base key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC.
- <a id="check-14-encrypt"></a>**ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- <a id="check-14-nist-800-108-c"></a>**NIST 800-108-C**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- <a id="check-14-nist-800-108-f"></a>**NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- <a id="check-14-nist-800-108-dpi"></a>**NIST 800-108-DPI**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
- <a id="check-14-asymmetric-key"></a>**Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare; the same from the first side with a third pair, which must give another key.
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
- <a id="check-14-aws-signature-version-4"></a>**AWS Signature Version 4**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Feature Not Supported: NOT_SUPPORTED
### Algorithms: key wrapping (Get, Export, Register, Import)

- <a id="check-15-aes-key-wrap-rfc-3394"></a>**AES Key Wrap (RFC 3394)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: wrong result: the key block has no Key Wrapping Data: the key came unwrapped
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*: pass. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
- <a id="check-15-aes-key-wrap-with-padding-rfc-5649"></a>**AES Key Wrap with Padding (RFC 5649)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: wrong result: the key block has no Key Wrapping Data: the key came unwrapped
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*: pass. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
- <a id="check-15-aes-gcm"></a>**AES-GCM**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Feature Not Supported: NOT_SUPPORTED
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Export: Feature Not Supported: NOT_SUPPORTED
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: server refuses Register: Feature Not Supported: NOT_SUPPORTED
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: server refuses Import: Feature Not Supported: NOT_SUPPORTED
- <a id="check-15-rsa-oaep"></a>**RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Cryptographic Failure: CRYPTO
    - *Get wrapped (SHA-1); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Cryptographic Failure: CRYPTO
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
        - every configuration: server refuses Register: Feature Not Supported: NOT_SUPPORTED
- <a id="check-15-rsa-pkcs1-v15"></a>**RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Cryptographic Failure: CRYPTO
- <a id="check-15-rsa-aes-key-wrap-ckm_rsa_aes_key_wrap"></a>**RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)**
    - *Get wrapped (Padding Method None, SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Cryptographic Failure: CRYPTO
- <a id="check-15-wrapped-for-a-cloud-rsa-oaep-then-rfc-5649"></a>**Wrapped for a cloud (RSA-OAEP, then RFC 5649)**
    - *a private key, PKCS#8; unwrap with OpenSSL*. Sent: Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES Key Wrap with Padding); unwrap both with OpenSSL.
        - every configuration: server refuses Wrap for a cloud: Cryptographic Failure: CRYPTO
- <a id="check-15-ecies-nist-curves"></a>**ECIES (NIST curves)**
    - *Get wrapped with a P-256 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- <a id="check-15-salsa-sealed-box-x25519"></a>**Salsa sealed box (X25519)**
    - *Get wrapped with a X25519 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - every configuration: server refuses Create Key Pair: Feature Not Supported: KERR4033:UnSupportedCurve
- <a id="check-15-encoding-option-ttlv-encoding"></a>**Encoding Option: TTLV Encoding**
    - *Get wrapped, Encoding Option TTLV Encoding*: pass. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV.
        - noted: the unwrapped data is a TTLV-encoded Key Value
    - *Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)*: pass. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV.
        - noted: Encoding Option in the response: None
        - noted: the unwrapped data is a TTLV-encoded Key Value
- <a id="check-15-wrapping-method-macsign"></a>**Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information, No Encoding); compare the key and the MAC with OpenSSL.
        - every configuration: server refuses Get: Feature Not Supported: NOT_SUPPORTED
### Attributes

- <a id="check-16-activation-date"></a>**Activation Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ActivationDate(4102444800)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *set by the server: Activation Date after Create (AES-256); Activate*: pass. Sent: Create (AES-256); Activate; Get Attributes (Activation Date).
        - noted: the server's value: ActivationDate(1798036194)
        - noted: the server's value: ActivationDate(1798036357)
        - noted: the server's value: ActivationDate(1798036534)
    - *a date in the past at Create makes the key Active*: pass. Sent: Create (AES-256, Activation Date in the past); Get Attributes (State).
- <a id="check-16-alternative-name"></a>**Alternative Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-always-sensitive"></a>**Always Sensitive**
    - *set by the server: Always Sensitive after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Always Sensitive).
        - noted: the server's value: AlwaysSensitive(false)
    - *true for a key created sensitive*: pass. Sent: Create (AES-256, Sensitive true); Get Attributes (Always Sensitive).
- <a id="check-16-application-specific-information"></a>**Application Specific Information**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-archive-date"></a>**Archive Date**
    - *set by the server: Archive Date after Archive*: pass. Sent: Create (AES-256); Archive; Get Attributes (Archive Date).
- <a id="check-16-certificate-attributes"></a>**Certificate Attributes**
    - *set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Subject CN).
        - noted: the server's value: CertificateSubjectCn("kmipkit-interop-attributes")
    - *set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Issuer CN).
        - noted: the server's value: CertificateIssuerCn("kmipkit-interop-attributes")
    - *set by the server: Certificate Subject CN after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Subject CN).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: CertificateSubjectCn("kmipkit-interop-attributes")
- <a id="check-16-certificate-length"></a>**Certificate Length**
    - *set by the server: Certificate Length after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Length).
        - noted: the server's value: CertificateLength(810)
    - *set by the server: Certificate Length after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Length).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: CertificateLength(897)
- <a id="check-16-certificate-type"></a>**Certificate Type**
    - *set by the server: Certificate Type after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Type).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: CertificateType(X509)
    - *set by the server: Certificate Type after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Type).
        - noted: the server's value: CertificateType(X509)
- <a id="check-16-certify-counter"></a>**Certify Counter**
    - *0 for a key never used*. Sent: Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the public key.
        - KMIP 2.0, every transport: not in this version: Certify Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Certify Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- <a id="check-16-comment"></a>**Comment**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Comment("a comment by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-compromise-date"></a>**Compromise Date**
    - *set by the server: Compromise Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*: pass. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Date).
        - noted: the server's value: CompromiseDate(1798036200)
        - noted: the server's value: CompromiseDate(1798036363)
        - noted: the server's value: CompromiseDate(1798036540)
- <a id="check-16-compromise-occurrence-date"></a>**Compromise Occurrence Date**
    - *set by the server: Compromise Occurrence Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*: pass. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Occurrence Date).
        - noted: the server's value: CompromiseOccurrenceDate(1700000000)
- <a id="check-16-contact-information"></a>**Contact Information**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ContactInformation("kmipkit-interop@example.com")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-credential-link"></a>**Credential Link**
    - *set by the client when a user is created*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Credential Link).
        - KMIP 2.0, every transport: not in this version: Credential Link does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Credential Link does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: DENIED
- <a id="check-16-cryptographic-algorithm"></a>**Cryptographic Algorithm**
    - *set by the server: Cryptographic Algorithm after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Algorithm).
        - noted: the server's value: CryptographicAlgorithm(Aes)
- <a id="check-16-cryptographic-domain-parameters"></a>**Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - every configuration: server refuses Create Key Pair: General Failure: FAILED
- <a id="check-16-cryptographic-length"></a>**Cryptographic Length**
    - *set by the server: Cryptographic Length after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Length).
        - noted: the server's value: CryptographicLength(256)
- <a id="check-16-cryptographic-parameters"></a>**Cryptographic Parameters**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-cryptographic-usage-mask"></a>**Cryptographic Usage Mask**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Get Attributes (the attribute).
- <a id="check-16-deactivation-date"></a>**Deactivation Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (DeactivationDate(4102531200)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Deactivation Date).
        - noted: the server's value: DeactivationDate(1798036201)
        - noted: the server's value: DeactivationDate(1798036364)
        - noted: the server's value: DeactivationDate(1798036540)
- <a id="check-16-deactivation-reason"></a>**Deactivation Reason**
    - *set by the server: the one Deactivate gave*. Sent: Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason).
        - KMIP 2.0, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Deactivate: Permission Denied: DENIED
- <a id="check-16-decrypt-counter"></a>**Decrypt Counter**
    - *0 for a key never used*. Sent: Create (AES-256); Get Attributes (Decrypt Counter).
        - KMIP 2.0, every transport: not in this version: Decrypt Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decrypt Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- <a id="check-16-description"></a>**Description**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Description("a description by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-destroy-date"></a>**Destroy Date**
    - *set by the server: Destroy Date after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Destroy Date).
        - noted: the server's value: DestroyDate(1798036201)
        - noted: the server's value: DestroyDate(1798036364)
        - noted: the server's value: DestroyDate(1798036541)
- <a id="check-16-digest"></a>**Digest**
    - *set by the server: Digest after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Digest).
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([236, 105, 5, 166, 246, 203, 170, 85, 77, 76, 62, 217, 188, 237, 126, 137, 8, 178, 167, 113, 11, 241, 253, 129, 82, 142, 24, 255, 225, 100, 110, 204]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([192, 36, 45, 11, 240, 92, 230, 51, 147, 249, 237, 214, 199, 202, 129, 105, 188, 92, 18, 236, 96, 166, 15, 78, 35, 250, 105, 194, 162, 66, 132, 119]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([113, 198, 145, 165, 205, 251, 252, 48, 190, 208, 40, 38, 82, 130, 22, 142, 87, 242, 137, 15, 225, 32, 216, 77, 138, 12, 122, 67, 121, 1, 56, 2]), key_format_type: Some(Raw) })
- <a id="check-16-digital-signature-algorithm"></a>**Digital Signature Algorithm**
    - *set by the server: Digital Signature Algorithm after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (Digital Signature Algorithm).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: DigitalSignatureAlgorithm(Sha256WithRsaEncryption)
    - *set by the server: Digital Signature Algorithm after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Digital Signature Algorithm).
        - noted: the server's value: DigitalSignatureAlgorithm(Sha256WithRsaEncryption)
- <a id="check-16-encrypt-counter"></a>**Encrypt Counter**
    - *goes up with each Encrypt*. Sent: Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes (Encrypt Counter) before and after each: 0, 1, 2.
        - KMIP 2.0, every transport: not in this version: Encrypt Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encrypt Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- <a id="check-16-extractable"></a>**Extractable**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Extractable(false)); Get Attributes (the attribute).
    - *set by the server: Extractable after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Extractable).
        - noted: the server's value: Extractable(true)
    - *a key that is not extractable is not returned*: pass. Sent: Create (AES-256, Extractable false); Create (AES-256); Get of the second, which must work; Get of the first, which must fail.
        - noted: Get is refused with Not Extractable
- <a id="check-16-fresh"></a>**Fresh**
    - *set by the server: Fresh after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Fresh).
        - noted: the server's value: Fresh(true)
    - *false once the key has been returned*: pass. Sent: Create (AES-256); Get; Get Attributes (Fresh).
- <a id="check-16-group-link"></a>**Group Link**
    - *set by the client when a key is created*. Sent: Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link).
        - KMIP 2.0, every transport: not in this version: Group Link does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Group Link does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: DENIED
- <a id="check-16-initial-date"></a>**Initial Date**
    - *set by the server: Initial Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Initial Date).
        - noted: the server's value: InitialDate(1798036202)
        - noted: the server's value: InitialDate(1798036365)
        - noted: the server's value: InitialDate(1798036541)
- <a id="check-16-key-format-type"></a>**Key Format Type**
    - *set by the server: Key Format Type after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Key Format Type).
        - noted: the server's value: KeyFormatType(Raw)
- <a id="check-16-key-value-location"></a>**Key Value Location**
    - *set by the server: Key Value Location after Register (AES-256 key without its Key Value, with a Key Value Location)*: pass. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Location).
        - noted: the server's value: KeyValueLocation(KeyValueLocation { value: "kmipkit-interop-elsewhere", location_type: UninterpretedTextString })
- <a id="check-16-key-value-present"></a>**Key Value Present**
    - *set by the server: Key Value Present after Register (AES-256 key without its Key Value, with a Key Value Location)*: pass. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Present).
        - noted: the server's value: KeyValuePresent(false)
- <a id="check-16-last-change-date"></a>**Last Change Date**
    - *set by the server: Last Change Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Last Change Date).
        - noted: the server's value: LastChangeDate(1798036202)
        - noted: the server's value: LastChangeDate(1798036365)
        - noted: the server's value: LastChangeDate(1798036542)
- <a id="check-16-lease-time"></a>**Lease Time**
    - *set by the server: Lease Time after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Lease Time).
        - noted: the server's value: LeaseTime(3600)
- <a id="check-16-link"></a>**Link**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Get Attributes (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
    - *set by the server: Link after Certify (of a public key the server holds)*. Sent: Certify (of a public key the server holds); Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Certify: Permission Denied: DENIED
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create Key Pair: General Failure: FAILED
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
- <a id="check-16-name"></a>**Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-never-extractable"></a>**Never Extractable**
    - *set by the server: Never Extractable after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Never Extractable).
        - noted: the server's value: NeverExtractable(false)
    - *true for a key created not extractable*: pass. Sent: Create (AES-256, Extractable false); Get Attributes (Never Extractable).
- <a id="check-16-nist-key-type"></a>**NIST Key Type**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Get Attributes (the attribute).
- <a id="check-16-nist-security-category"></a>**NIST Security Category**
    - *3, for ML-DSA-65*. Sent: Create Key Pair (ML-DSA-65); Get Attributes (NIST Security Category) of the private key.
        - KMIP 2.0, every transport: not in this version: NIST Security Category does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: NIST Security Category does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Key Pair: Invalid Message: SPECIFICATION_ERROR:MISSING-MANDATORY-FIELD:PrivateTemplate:CryptographicLength
- <a id="check-16-object-class"></a>**Object Class**
    - *User, for a key created without it*. Sent: Create (AES-256); Get Attributes (Object Class).
        - KMIP 2.0, every transport: not in this version: Object Class does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Object Class does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- <a id="check-16-object-group"></a>**Object Group**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Get Attributes (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Object Group does not exist in KMIP 3.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ObjectGroup("kmipkit-interop-group")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Object Group does not exist in KMIP 3.0
- <a id="check-16-object-type"></a>**Object Type**
    - *set by the server: Object Type after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Object Type).
        - noted: the server's value: ObjectType(SymmetricKey)
- <a id="check-16-opaque-data-type"></a>**Opaque Data Type**
    - *set by the server: Opaque Data Type after Register (Opaque Object)*. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-original-creation-date"></a>**Original Creation Date**
    - *set by the server: Original Creation Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Original Creation Date).
        - noted: the server's value: OriginalCreationDate(1798036204)
        - noted: the server's value: OriginalCreationDate(1798036366)
        - noted: the server's value: OriginalCreationDate(1798036542)
- <a id="check-16-pkcs12-friendly-name"></a>**PKCS#12 Friendly Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Pkcs12FriendlyName("kmipkit-interop-friendly")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-process-start-date"></a>**Process Start Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProcessStartDate(4102448400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-protect-stop-date"></a>**Protect Stop Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProtectStopDate(4102452000)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-protection-level"></a>**Protection Level**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProtectionLevel(High)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-protection-period"></a>**Protection Period**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProtectionPeriod(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-protection-storage-mask"></a>**Protection Storage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Get Attributes (the attribute).
        - every configuration: server refuses Create: Protection Storage Unavailable: KERR4048:ProtectionStorageMask:Unavailable
- <a id="check-16-quantum-safe"></a>**Quantum Safe**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Get Attributes (the attribute).
        - every configuration: server refuses Create: General Failure: KERR4049:QuantumSafe:Unavailable
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (QuantumSafe(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-random-number-generator"></a>**Random Number Generator**
    - *set by the server: Random Number Generator after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Random Number Generator).
        - noted: the server's value: RandomNumberGenerator(RngParameters { rng_algorithm: Drbg, cryptographic_algorithm: Some(Aes), cryptographic_length: Some(256), hashing_algorithm: None, drbg_algorithm: None, recommended_curve: None, fips186_variation: None, prediction_resistance: None })
- <a id="check-16-revocation-reason"></a>**Revocation Reason**
    - *set by the server: Revocation Reason after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*: pass. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Revocation Reason).
        - noted: the server's value: RevocationReason(RevocationReason { code: KeyCompromise, message: Some("kmipkit interoperability test") })
- <a id="check-16-rotate-automatic"></a>**Rotate Automatic**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- <a id="check-16-rotate-date"></a>**Rotate Date**
    - *set by the server: Rotate Date after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Date).
        - KMIP 2.0, every transport: not in this version: Rotate Date does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute
- <a id="check-16-rotate-generation"></a>**Rotate Generation**
    - *set by the server: Rotate Generation after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Generation).
        - KMIP 2.0, every transport: not in this version: Rotate Generation does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute
- <a id="check-16-rotate-interval"></a>**Rotate Interval**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateInterval(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- <a id="check-16-rotate-latest"></a>**Rotate Latest**
    - *set by the server: Rotate Latest after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest).
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute
    - *not true on the key that was replaced*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of each key.
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: wrong result: Rotate Latest is not true on the replacement either
        - noted: the replaced key has no Rotate Latest
- <a id="check-16-rotate-name"></a>**Rotate Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *written as a Text String, as KMIP 3.0 writes it*. Sent: Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand.
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- <a id="check-16-rotate-offset"></a>**Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- <a id="check-16-sensitive"></a>**Sensitive**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Sensitive(true)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Sensitive(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - noted: the object had the attribute: set with Modify Attribute
    - *set by the server: Sensitive after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Sensitive).
        - noted: the server's value: Sensitive(false)
    - *a sensitive key is not returned in the clear*: pass. Sent: Create (AES-256, Sensitive true); Create (AES-256); Get of the second, which must work; Get of the first, which must fail.
        - noted: Get is refused with Sensitive
- <a id="check-16-short-unique-identifier"></a>**Short Unique Identifier**
    - *set by the server, as the library reads it*: pass. Sent: Create (AES-256); Get Attributes (Short Unique Identifier).
    - *set by the server, accepting a Text String where the standard has a Byte String*: pass. Sent: Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand.
        - noted: 32 bytes: "�t�\\u{18}��\>A^��]$�]M\\0K8�=B\\u{2}��ji�\\u{12}\\u{13}\\r\\u{b}"
        - noted: 32 bytes: "�i7�x�Nԧ�\`�C�X�K�F�\\u{7}ȅq\\rB����"
        - noted: 32 bytes: "\<��oxǝR\\n��\\\\\\u{c}\\u{4}\\u{1f}��O0\\u{9d4ee}��ԯ�D\\u{18}��"
- <a id="check-16-sign-counter"></a>**Sign Counter**
    - *goes up with each Sign*. Sent: Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter) before and after: 0, 1.
        - KMIP 2.0, every transport: not in this version: Sign Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Sign Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- <a id="check-16-signature-verify-counter"></a>**Signature Verify Counter**
    - *goes up with each Signature Verify*. Sent: Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once (Valid); Get Attributes (Signature Verify Counter) before and after: 0, 1.
        - KMIP 2.0, every transport: not in this version: Signature Verify Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Signature Verify Counter does not exist in KMIP 2.1
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute, which a key always has
- <a id="check-16-state"></a>**State**
    - *set by the server: State after Create (AES-256); Activate*: pass. Sent: Create (AES-256); Activate; Get Attributes (State).
        - noted: the server's value: State(Active)
    - *set by the server: State after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (State).
        - noted: the server's value: State(Destroyed)
- <a id="check-16-unique-identifier"></a>**Unique Identifier**
    - *set by the server: Unique Identifier after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Unique Identifier).
        - noted: the server's value: UniqueIdentifier(Id("\<id\>"))
- <a id="check-16-usage-limits"></a>**Usage Limits**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Get Attributes (the attribute).
    - *the count goes down with use*: pass. Sent: Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) three times; Get Attributes (Usage Limits).
        - noted: after three uses: Some(UsageLimits(UsageLimits { total: 2, count: Some(0), unit: Object }))
        - noted: the third Encrypt is refused with Permission Denied
- <a id="check-16-vendor-attribute"></a>**Vendor Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-x509-certificate-identifier"></a>**X.509 Certificate Identifier**
    - *set by the server: X.509 Certificate Identifier after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Identifier).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: X509CertificateIdentifier(X509CertificateIdentifier { issuer_distinguished_name: [48, 129, 166, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 85, 83, 49, 11, 48, 9, 6, 3, 85, 4, 8, 19, 2, 67, 65, 49, 17, 48, 15, 6, 3, 85, 4, 7, 19, 8, 67, 97, 109, 112, 98, 101, 108, 108, 49, 21, 48, 19, 6, 3, 85, 4, 10, 19, 12, 79, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 49, 29, 48, 27, 6, 3, 85, 4, 11, 19, 20, 73, 110, 102, 111, 114, 109, 97, 116, 105, 111, 110, 32, 83, 101, 99, 117, 114, 105, 116, 121, 49, 24, 48, 22, 6, 3, 85, 4, 3, 19, 15, 75, 77, 73, 80, 75, 105, 116, 32, 84, 101, 115, 116, 32, 67, 65, 49, 39, 48, 37, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 1, 22, 24, 105, 110, 102, 111, 115, 101, 99, 64, 111, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 46, 99, 111, 109], certificate_serial_number: [2, 9, 0, 239, 70, 123, 155, 223, 43, 217, 160] })
        - noted: the server's value: X509CertificateIdentifier(X509CertificateIdentifier { issuer_distinguished_name: [48, 129, 166, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 85, 83, 49, 11, 48, 9, 6, 3, 85, 4, 8, 19, 2, 67, 65, 49, 17, 48, 15, 6, 3, 85, 4, 7, 19, 8, 67, 97, 109, 112, 98, 101, 108, 108, 49, 21, 48, 19, 6, 3, 85, 4, 10, 19, 12, 79, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 49, 29, 48, 27, 6, 3, 85, 4, 11, 19, 20, 73, 110, 102, 111, 114, 109, 97, 116, 105, 111, 110, 32, 83, 101, 99, 117, 114, 105, 116, 121, 49, 24, 48, 22, 6, 3, 85, 4, 3, 19, 15, 75, 77, 73, 80, 75, 105, 116, 32, 84, 101, 115, 116, 32, 67, 65, 49, 39, 48, 37, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 1, 22, 24, 105, 110, 102, 111, 115, 101, 99, 64, 111, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 46, 99, 111, 109], certificate_serial_number: [2, 9, 0, 145, 164, 242, 52, 11, 4, 108, 21] })
        - noted: the server's value: X509CertificateIdentifier(X509CertificateIdentifier { issuer_distinguished_name: [48, 129, 166, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 85, 83, 49, 11, 48, 9, 6, 3, 85, 4, 8, 19, 2, 67, 65, 49, 17, 48, 15, 6, 3, 85, 4, 7, 19, 8, 67, 97, 109, 112, 98, 101, 108, 108, 49, 21, 48, 19, 6, 3, 85, 4, 10, 19, 12, 79, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 49, 29, 48, 27, 6, 3, 85, 4, 11, 19, 20, 73, 110, 102, 111, 114, 109, 97, 116, 105, 111, 110, 32, 83, 101, 99, 117, 114, 105, 116, 121, 49, 24, 48, 22, 6, 3, 85, 4, 3, 19, 15, 75, 77, 73, 80, 75, 105, 116, 32, 84, 101, 115, 116, 32, 67, 65, 49, 39, 48, 37, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 1, 22, 24, 105, 110, 102, 111, 115, 101, 99, 64, 111, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 46, 99, 111, 109], certificate_serial_number: [2, 9, 0, 252, 1, 52, 119, 92, 14, 225, 75] })
    - *set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Identifier).
        - noted: the server's value: X509CertificateIdentifier(X509CertificateIdentifier { issuer_distinguished_name: [48, 85, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 69, 83, 49, 33, 48, 31, 6, 3, 85, 4, 10, 12, 24, 75, 77, 73, 80, 75, 105, 116, 32, 105, 110, 116, 101, 114, 111, 112, 101, 114, 97, 98, 105, 108, 105, 116, 121, 49, 35, 48, 33, 6, 3, 85, 4, 3, 12, 26, 107, 109, 105, 112, 107, 105, 116, 45, 105, 110, 116, 101, 114, 111, 112, 45, 97, 116, 116, 114, 105, 98, 117, 116, 101, 115], certificate_serial_number: [2, 4, 18, 52, 86, 120] })
- <a id="check-16-x509-certificate-issuer"></a>**X.509 Certificate Issuer**
    - *set by the server: X.509 Certificate Issuer after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Issuer).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: X509CertificateIssuer(X509CertificateIssuer { issuer_distinguished_name: [48, 129, 166, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 85, 83, 49, 11, 48, 9, 6, 3, 85, 4, 8, 19, 2, 67, 65, 49, 17, 48, 15, 6, 3, 85, 4, 7, 19, 8, 67, 97, 109, 112, 98, 101, 108, 108, 49, 21, 48, 19, 6, 3, 85, 4, 10, 19, 12, 79, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 49, 29, 48, 27, 6, 3, 85, 4, 11, 19, 20, 73, 110, 102, 111, 114, 109, 97, 116, 105, 111, 110, 32, 83, 101, 99, 117, 114, 105, 116, 121, 49, 24, 48, 22, 6, 3, 85, 4, 3, 19, 15, 75, 77, 73, 80, 75, 105, 116, 32, 84, 101, 115, 116, 32, 67, 65, 49, 39, 48, 37, 6, 9, 42, 134, 72, 134, 247, 13, 1, 9, 1, 22, 24, 105, 110, 102, 111, 115, 101, 99, 64, 111, 114, 103, 97, 110, 105, 122, 97, 116, 105, 111, 110, 46, 99, 111, 109], issuer_alternative_names: [] })
    - *set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Issuer).
        - noted: the server's value: X509CertificateIssuer(X509CertificateIssuer { issuer_distinguished_name: [48, 85, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 69, 83, 49, 33, 48, 31, 6, 3, 85, 4, 10, 12, 24, 75, 77, 73, 80, 75, 105, 116, 32, 105, 110, 116, 101, 114, 111, 112, 101, 114, 97, 98, 105, 108, 105, 116, 121, 49, 35, 48, 33, 6, 3, 85, 4, 3, 12, 26, 107, 109, 105, 112, 107, 105, 116, 45, 105, 110, 116, 101, 114, 111, 112, 45, 97, 116, 116, 114, 105, 98, 117, 116, 101, 115], issuer_alternative_names: [] })
- <a id="check-16-x509-certificate-subject"></a>**X.509 Certificate Subject**
    - *set by the server: X.509 Certificate Subject after Certify (a certificate the server issues)*: pass. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Subject).
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server's value: X509CertificateSubject(X509CertificateSubject { subject_distinguished_name: [48, 85, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 69, 83, 49, 33, 48, 31, 6, 3, 85, 4, 10, 12, 24, 75, 77, 73, 80, 75, 105, 116, 32, 105, 110, 116, 101, 114, 111, 112, 101, 114, 97, 98, 105, 108, 105, 116, 121, 49, 35, 48, 33, 6, 3, 85, 4, 3, 12, 26, 107, 109, 105, 112, 107, 105, 116, 45, 105, 110, 116, 101, 114, 111, 112, 45, 97, 116, 116, 114, 105, 98, 117, 116, 101, 115], subject_alternative_names: [] })
    - *set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Subject).
        - noted: the server's value: X509CertificateSubject(X509CertificateSubject { subject_distinguished_name: [48, 85, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 69, 83, 49, 33, 48, 31, 6, 3, 85, 4, 10, 12, 24, 75, 77, 73, 80, 75, 105, 116, 32, 105, 110, 116, 101, 114, 111, 112, 101, 114, 97, 98, 105, 108, 105, 116, 121, 49, 35, 48, 33, 6, 3, 85, 4, 3, 12, 26, 107, 109, 105, 112, 107, 105, 116, 45, 105, 110, 116, 101, 114, 111, 112, 45, 97, 116, 116, 114, 105, 98, 117, 116, 101, 115], subject_alternative_names: [] })
### What each KMIP version defines

- <a id="check-17-query-operations-only-operations-of-the-version"></a>**Query Operations: only operations of the version**
    - *the answer in this version*: pass. Sent: Query (Query Operations).
        - noted: 50 operations listed
        - noted: 55 operations listed
        - noted: 60 operations listed
- <a id="check-17-query-objects-only-object-types-of-the-version"></a>**Query Objects: only object types of the version**
    - *the answer in this version*: pass. Sent: Query (Query Objects).
        - noted: 9 object types listed
        - noted: 14 object types listed
- <a id="check-17-get-attributes-every-attribute-as-the-version-defines-it"></a>**Get Attributes: every attribute as the version defines it**
    - *all those of a symmetric key*: pass. Sent: Create (AES-256); Get Attributes with no Attribute Reference.
        - noted: 22 attributes read
        - noted: 23 attributes read
- <a id="check-17-links-link-20-21-an-attribute-for-each-type-30"></a>**Links: Link (2.0, 2.1), an attribute for each type (3.0)**
    - *between the keys of a pair*: pass. Sent: Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other).
- <a id="check-17-groups-object-group-20-21-group-link-30"></a>**Groups: Object Group (2.0, 2.1), Group Link (3.0)**
    - *Locate finds the objects of a group*. Sent: Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create: Permission Denied: DENIED
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: DENIED
- <a id="check-17-unique-identifier-a-name-reference-30"></a>**Unique Identifier: a Name Reference (3.0)**
    - *Get of an object by its Name*. Sent: Create (AES-256, Name); Get (Unique Identifier: a Name Reference).
        - KMIP 2.0, every transport: not in this version: Name Reference does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Name Reference does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Get: Object Not Found: OBJECT_NOT_FOUND
### Crypto-agility: changing keys and algorithms

- <a id="check-18-re-key-the-name-moves-to-the-new-key"></a>**Re-key: the Name moves to the new key**
    - *an Active AES key with a Name*: pass. Sent: Create (with a Name); Activate; Re-key; Get Attributes (Name) of both.
        - noted: Names of the new key: ["\<name\>"]; of the old key: []
- <a id="check-18-re-key-the-old-key-still-decrypts"></a>**Re-key: the old key still decrypts**
    - *what it encrypted before*: pass. Sent: Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt with it.
        - noted: State of the old key after Re-key: Active
- <a id="check-18-re-key-a-new-cryptographic-length"></a>**Re-key: a new Cryptographic Length**
    - *AES-128 to AES-256*. Sent: Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the new key.
        - every configuration: server refuses Re-key: General Failure: SINGLE_INSTANCE
- <a id="check-18-locate-by-name-and-state-the-key-in-use-after-re-key"></a>**Locate by Name and State: the key in use after Re-key**
    - *Name and State Active*: pass. Sent: Create (with a Name); Activate; Re-key; Locate (Name, State Active).
- <a id="check-18-locate-by-rotate-name-and-rotate-latest"></a>**Locate by Rotate Name and Rotate Latest**
    - *after Re-key*. Sent: Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; Re-key; Locate (Rotate Name, Rotate Latest true).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
- <a id="check-18-batch-decrypt-with-ephemeral-then-encrypt-of-its-output"></a>**Batch: Decrypt with Ephemeral, then Encrypt of its output**
    - *from one AES key to another*. Sent: Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the output of the Decrypt) with another; Decrypt with that one.
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: wrong result: the server returned the plaintext of the ephemeral Decrypt
- <a id="check-18-replacement-links-written-by-the-client"></a>**Replacement links written by the client**
    - *Replacement Object and Replaced Object*: pass. Sent: Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: Replaced Object) to the second; Get Attributes (Link).
- <a id="check-18-rotate-automatic-a-short-interval-rotates-the-key"></a>**Rotate Automatic: a short interval rotates the key**
    - *Rotate Interval of 3 seconds, 4 seconds later*. Sent: Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; Get Attributes (Link: Replacement Object, Rotate Generation) of it and of each replacement.
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: wrong result: the key has no replacement 4 seconds later
        - noted: Rotate Generation of the key: Some(RotateGeneration(0)); its replacements: []
- <a id="check-18-quantum-safe-aes-128-for-13-years-is-refused-qs-m-2"></a>**Quantum Safe: AES-128 for 13 years is refused (QS-M-2)**
    - *Protection Level High, Protection Period 409968000 seconds, Quantum Safe true*: pass. Sent: Create (AES-128, Protection Level High, Protection Period 13 years), which must work; the same with Quantum Safe true: the test case QS-M-2 expects Operation Failed.
        - noted: refused: Some(GeneralFailure) Some("KERR4049:QuantumSafe:Unavailable")
- <a id="check-18-opaque-object-last-change-date-follows-a-change"></a>**Opaque Object: Last Change Date follows a change**
    - *a Name added*: pass. Sent: Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add Attribute (Name); Get Attributes (Last Change Date).
        - noted: Digest: present
        - noted: Last Change Date before: 1798036209; after: Some(1798036210)
        - noted: Last Change Date before: 1798036383; after: Some(1798036384)
        - noted: Last Change Date before: 1798036567; after: Some(1798036568)
- <a id="check-18-protect-stop-date-past-it-encrypt-is-refused"></a>**Protect Stop Date: past it, Encrypt is refused**
    - *5 seconds after Create, 7 seconds later*: pass. Sent: Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt.
        - noted: refused: Some(WrongKeyLifecycleState) Some("DENIED:AFTER-PROTECT_STOP_DATE")
- <a id="check-18-set-constraints-a-create-outside-them-is-refused"></a>**Set Constraints: a Create outside them is refused**
    - *symmetric keys of 256 bits only*. Sent: Create (AES-128), which must work; Set Constraints (Object Types: Symmetric Key; Attributes: Cryptographic Length 256); Create (AES-128); Create (AES-256); Set Constraints (none, or else empty).
        - KMIP 2.0, every transport: not in this version: Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: wrong result: the server created an AES-128 key under a constraint of 256 bits
- <a id="check-18-application-specific-information-two-instances-in-one-create"></a>**Application Specific Information: two instances in one Create**
    - *two namespaces*: pass. Sent: Create (AES-256, two Application Specific Information); Get Attributes.
        - noted: ["kmipkit-agility: one", "kmipkit-verify: the program's"]
- <a id="check-18-application-specific-information-1024-characters-of-application-data"></a>**Application Specific Information: 1024 characters of Application Data**
    - *a JSON text of 1024 characters*: pass. Sent: Create (AES-256, Application Specific Information); Get Attributes.
- <a id="check-18-application-specific-information-in-the-common-attributes-of-create-key-pair"></a>**Application Specific Information: in the common attributes of Create Key Pair**
    - *RSA-2048*: pass. Sent: Create Key Pair (Application Specific Information in the common attributes); Get Attributes of both keys.
        - noted: the private key: ["kmipkit-agility: pair"]
        - noted: the public key: ["kmipkit-agility: pair"]
- <a id="check-18-application-specific-information-kept-by-register"></a>**Application Specific Information: kept by Register**
    - *an AES-256 key*: pass. Sent: Register (Symmetric Key, Application Specific Information); Get Attributes.
        - noted: the key: ["kmipkit-agility: registered"]
- <a id="check-18-application-specific-information-re-key-gives-it-to-the-new-key"></a>**Application Specific Information: Re-key gives it to the new key**
    - *an Active AES key with one*: pass. Sent: Create (Application Specific Information); Activate; Re-key; Get Attributes of the new key.
        - noted: the new key: ["kmipkit-agility: rotated"]
- <a id="check-18-policy-a-key-by-recipe"></a>**Policy: a key by recipe**
    - *AES-256, named by the program*: pass. Sent: Create (as the recipe says); Get Attributes (Cryptographic Algorithm, Cryptographic Length); Locate (Name).
- <a id="check-18-policy-a-key-pair-by-recipe"></a>**Policy: a key pair by recipe**
    - *RSA-2048, each key with its Name*: pass. Sent: Create Key Pair (as the recipe says); Activate both; the key by its name, of each.
- <a id="check-18-policy-whether-the-server-can-make-its-keys"></a>**Policy: whether the server can make its keys**
    - *what the check says, and what the server does*: pass. Sent: Query; Create and Create Key Pair (as each recipe says).
        - noted: dek: unknown (the server does not say it is a product that was verified)
        - noted: signing: unknown (the server does not say it is a product that was verified)
        - noted: signing-long: unknown (the server does not say it is a product that was verified)
- <a id="check-18-policy-what-a-rule-refuses-is-not-sent"></a>**Policy: what a rule refuses is not sent**
    - *an AES-128 key, where the policy asks for 256 bits*: pass. Sent: Create (AES-128, refused before it is sent); Locate (Name).
- <a id="check-18-policy-a-field-a-rule-fills-in"></a>**Policy: a field a rule fills in**
    - *Contact Information*: pass. Sent: Create (AES-256, the rule adds the attribute); Get Attributes (Contact Information).
- <a id="check-18-policy-warn-mode-sends-and-reports"></a>**Policy: warn mode sends and reports**
    - *a field it would fill in*: pass. Sent: Create (AES-256, sent as it is); Get Attributes (Contact Information).
- <a id="check-18-policy-the-mark-of-the-policies-in-a-key"></a>**Policy: the mark of the policies in a key**
    - *Application Specific Information*: pass. Sent: Create (as the recipe says, marked); Get Attributes (Application Specific Information); Locate (by it).
- <a id="check-18-policy-the-inventory"></a>**Policy: the inventory**
    - *a key made under the policy, and one the policy would refuse today; whether each resists a quantum computer; the inventory as CSV and as a CBOM*: pass. Sent: Create (as the recipe says); Create (AES-128, without the policy); Locate and Get Attributes of every key.
- <a id="check-18-policy-a-new-version-while-the-program-runs"></a>**Policy: a new version while the program runs**
    - *from a folder*: pass. Sent: Create (as the recipe says: AES-128); the policy changes; Create (as the recipe says: AES-256); Get Attributes (Cryptographic Length).
- <a id="check-18-policy-a-key-rotated-by-its-name"></a>**Policy: a key rotated by its name**
    - *AES-256, with what the old key encrypted*: pass. Sent: Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; Decrypt with the old key; Encrypt and Decrypt with the new one.
- <a id="check-18-policy-a-key-pair-rotated-by-its-name"></a>**Policy: a key pair rotated by its name**
    - *RSA-2048*: pass. Sent: Create Key Pair (as the recipe says); Activate both; Re-key Key Pair; the key by its name.
- <a id="check-18-policy-a-key-that-is-not-due-is-not-rotated"></a>**Policy: a key that is not due is not rotated**
    - *just made, with rotate_every 90 days*: pass. Sent: Create (as the recipe says); Activate; Get Attributes (its dates).
- <a id="check-18-policy-a-key-migrated-to-what-the-recipe-says-now"></a>**Policy: a key migrated to what the recipe says now**
    - *AES-128 to AES-256, with what the old key encrypted*: pass. Sent: Create (as the recipe says: AES-128); Activate; Encrypt; the policy changes; Create (AES-256); the links, the Name and Activate; the key by its name; Decrypt with the old key.
- <a id="check-18-policy-data-encrypted-again-inside-the-server"></a>**Policy: data encrypted again inside the server**
    - *in one batch, without giving the plaintext*. Sent: Create (as the recipe says); Activate; Encrypt; Re-key; Decrypt with the old key and Encrypt with the new one; Decrypt.
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: wrong result: encrypting again: the server does not re-encrypt without giving the plaintext to the program, which did not allow it: it gives it although it is asked not to (Ephemeral)
- <a id="check-18-policy-data-encrypted-again-through-the-program"></a>**Policy: data encrypted again through the program**
    - *the plaintext comes and goes back*: pass. Sent: Create (as the recipe says); Activate; Encrypt; Re-key; Decrypt with the old key and Encrypt with the new one; Decrypt.
- <a id="check-18-policy-two-signatures-of-a-document"></a>**Policy: two signatures of a document**
    - *RSA-2048 and RSA-3072, PSS with SHA-256*: pass. Sent: Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both; the same with one altered.
- <a id="check-18-envelope-seal-and-open"></a>**Envelope: seal and open**
    - *an Active AES-256 key*: pass. Sent: Create; Activate; Encrypt (the data key, AES-GCM); Decrypt.
- <a id="check-18-envelope-a-changed-byte-or-another-context-is-refused"></a>**Envelope: a changed byte or another context is refused**
    - *an Active AES-256 key*: pass. Sent: Create; Activate; Encrypt; Decrypt (twice).
- <a id="check-18-envelope-rewrap-to-another-key"></a>**Envelope: rewrap to another key**
    - *two Active AES-256 keys*: pass. Sent: Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt.
- <a id="check-18-envelope-rewrap-of-files-resumable"></a>**Envelope: rewrap of files, resumable**
    - *three files sealed with one Active AES-256 key, moved to another*: pass. Sent: Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); Decrypt.
- <a id="check-18-certificates-the-one-that-ends-soon"></a>**Certificates: the one that ends soon**
    - *of 30 days, asked for those that end within 60*: pass. Sent: Register (a self-signed certificate made here); Locate, and Get Attributes and Get of every certificate.
- <a id="check-18-certificates-one-issued-again"></a>**Certificates: one issued again**
    - *a certificate the server issued*: pass. Sent: Certify; Activate; Get and Get Attributes; Re-certify, with a PKCS#10 request if the server refuses without one; Get and Get Attributes of both; their links.
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the server did not certify a public key from attributes: the certificate is of a PKCS#10 request, signed by an authority of the server
        - noted: the server renews the certificate with its request sent again
        - noted: Dates: the new certificate \<id\> does not last longer than \<id\>: it ends at 1829572261 (seconds since 1970), by its own date or by the Deactivation Date of the object
        - noted: Dates: the new certificate \<id\> does not last longer than \<id\>: it ends at 1829572436 (seconds since 1970), by its own date or by the Deactivation Date of the object
        - noted: Dates: the new certificate \<id\> does not last longer than \<id\>: it ends at 1829572618 (seconds since 1970), by its own date or by the Deactivation Date of the object

<!-- End of the list of the report. -->
