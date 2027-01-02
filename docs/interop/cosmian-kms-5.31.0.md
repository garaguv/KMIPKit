# Eviden KMS (formerly Cosmian KMS) 5.31.0

| | |
|---|---|
| Server | Eviden KMS 5.31.0, the Docker image, non-FIPS build, mutual TLS |
| When | 2026-12-30, with a build of KMIPKit 1.6.1, before its release. Before, 5.31.0 on 2026-12-27, with 1.5.0, and 5.30.0 from 2026-12-07 on. |
| KMIP versions | 2.0 and 2.1. The server does not offer 3.0. |
| Transports and encodings | TTLV over TLS, TTLV over HTTPS, JSON over HTTPS. The server offers no XML, and JSON only over HTTPS. |
| Checks | 628 of the suite `kmip` in each of the six configurations. 3336 were tried in all: the others are not in that version of KMIP (402) or were not run (30). |
| Pass | 2577: 1756 with the library as it is by default, and 821 more only with the options that adapt it to a server (all but 40 of those over JSON, where the server refuses masks written by name, the library's default) |
| Do not pass | 759. Most are features Cosmian documents as missing and refuses cleanly; the rest are the discrepancies below (D1 to D37). |
| What it adds to KMIP | 135 of the 141 checks of the suite `vendor` pass. The one that does not, in each configuration, is [D20](#d20-rsa-oaep-with-aes-128-gcm-through-encrypt). |
| Defects of the library found | None that contradicts the standard |

Below the tables: [the differences](#the-differences), each with whose it is;
[what Cosmian answered](#what-cosmian-answered) (<https://github.com/Cosmian/kms/issues/1674>);
[what to change, and where](#what-to-change-and-where), the decision document
for each difference that affects the library; and [every check](#every-check).

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it. *Cosmian*, below, is its maker, now part of Eviden.

What this says about the library, and what it does not:

- Over TTLV, on both transports, the library and this server understand
  each other on every operation the server documents as supported.
- Over JSON, the library as it is by default is of little use against this
  version of the server, which does not read the standard names that have
  an underscore nor masks written by name; with `EnumerationNames::Hexadecimal`
  and `MaskNames::Number`, forms the KMIP Profiles also define, the results
  come close to those of TTLV. The
  server's [profile](#its-profile) sets that and the rest it needs.
- XML is not in this server. It has met another, [keytend-kmip-server](keytend-kmip-server-0.10.0-rc.1.md). KMIP 3.0 has met:
  [Utimaco ESKM](utimaco-eskm-8.54.9.md).
- The names of its vendor attributes, read in its sources, are in
  [vendors.md](../vendors.md#the-vendor-attributes-of-cosmian-kms). Three were
  exchanged with 5.31.0 on 2026-12-27, from the eight languages: `tag`, set, read,
  located by and deleted; and `requested_validity_days` and `x509-extension`, in the
  certificate that *Certify* made. Without the first of these two a certificate
  lasted 365 days. They are rows of the suite `vendor`.
- The same day, 5.31.0 did a *Query* with a *Message Extension* that it does not
  know and is not critical, and refused one that is critical with *Unknown Message
  Extension*, as KMIP says.
- It is one server, one version, one configuration. Another server is
  another report.

The same verification written in the other seven languages gives the same
report against this server, line for line but for the notes
([interop.md](../interop.md#the-complete-verification)).

**Note of 2026-12-30.** With KMIPKit 1.5.0, on 2026-12-27, 2583 passed, 1770 of them the standard way.
What changed is the verification: it says a *Protection Storage Mask* as KMIP does, which the server does
not read ([D37](#d37-protection-storage-masks-is-not-read)), and over JSON four checks of batches and the
one of a *PGP Key* pass only the flexible way, since their keys have a *Cryptographic Usage Mask* now (K2).

**Note of 2026-12-27.** What changed from 5.30.0 to 5.31.0, and why:

| What | 5.30.0 | 5.31.0 | Why |
|---|---|---|---|
| *Get* and *Export* of an RSA or EC public key in X.509; a *Transparent DSA Public Key* registered and given back | ❌ | ✅ | The server ([D24](#d24-smaller-differences-with-the-documentation)) |
| *Asynchronous Indicator* Mandatory | Ignored | Refused | The server ([D16](#d16-asynchronous-indicator-mandatory-is-answered-synchronously)) |
| *Rotate Name*, and *Locate* by it | ❌ | 🔧 in 2.1 | The server ([D8](#d8-rotate-name-must-be-a-text-string)). Its value has to be the *Unique Identifier* |
| A key wrapped with RSA PKCS#1 v1.5, in JSON | ❌ | 🔧 | KMIPKit 1.5.0 reads names in any case ([D3](#d3-enumeration-names-in-json-responses-that-the-library-cannot-read)) |
| Key wrapping with AES-GCM, four checks | ✅ | ❌ | The verification: it asks for the IV where KMIP puts it ([D36](#d36-a-key-wrapped-with-aes-gcm-has-its-iv-inside)). With the IV where this server puts it they pass, in [what Cosmian adds](#19-what-cosmian-kms-adds-to-kmip) |
| *Certify* of a request, *Re-certify*, *Validate*, and *Link*, *Certificate Length* and *Certificate Type* of a certificate it made | ✅ | 🔧 | The verification: it names the subject as KMIP says first ([D13](#d13-certify-does-not-read-the-standard-certificate-attributes)) |
| *Profile*, *Validation* and *Capability Information* | ❌ | Not run | The verification: what a server does not offer is no failure ([D26](#d26-query-returns-no-profile-validation-or-capability-information)) |

What Cosmian adds to KMIP has tables of its own, 19 and 20. Policies, envelopes,
certificates and signatures for other libraries, which were in table 18 and in table
11, are not of KMIP and left this page. They have suites of their own, run again on
2026-12-30 in the six configurations:

| Suite | Pass | What does not |
|---|---:|---|
| `agility` | 132 of 144 | Data encrypted again inside the server ([D27](#d27-data-naming-an-earlier-output-is-encrypted-as-bytes)), and the renewal of a certificate, whose old one is deactivated ([D32](#d32-re-certify-deactivates-the-old-certificate)) |
| `data` | 120 of 120 | |
| `signing` | 78 of 78 | |
| `client` | 108 of 108 | |
| `transfer` | 76 of 78 | In JSON, a key that goes wrapped to the second server, KMIPKit's test server: the flexible way registers it, and that server keeps it wrapped and does not use it. With Eviden KMS as the second server it passes, and a pair of P-256 does not: it says ECDH ([D34](#d34-an-ec-key-that-is-registered-is-said-to-be-of-ecdh)) |
| `tools` | 87 of 99 | `kmipkit object backup`, which says that it leaves the *Short Unique Identifier* out ([D6](#d6-short-unique-identifier-is-a-text-string)), and `kmipkit crypto verify`, which is told that a signature with PKCS#1 v1.5 is not valid ([D10](#d10-sign-with-pkcs1-v15-padding-returns-rsassa-pss)). Those over JSON need the server's profile (`--profile`). The operator of Kubernetes, Terraform and the PKCS#11 module were not tried |
| `oasis` | 421 of 979 | Many begin with *Interop*, which is disabled in the server; others expect an asynchronous answer, or the exact reason of a refusal |

`kmipkit-probe` over TTLV and JSON finds the five settings of [the profile](#its-profile)
that KMIPKit needs told, with the same values as in 5.30.0.

**Note of 2026-12-16**, of 5.30.0. The checks were made stricter, in the seven
languages: before, 1834 and 801. Six outcomes changed, all over
JSON and from "pass" to "flexible only": *Login*, *Logout* and the ticket of
*Credential*, in 2.0 and 2.1. They ended in a *Query*, which a server may
answer to anybody, and now in a *Create*, whose mask this server does not read
by name (K2). *Login* still does not prove that the server reads the ticket:
it knows the client by its TLS certificate, and does the same *Create* with no
credential. That *Logout* ends the ticket is proved: it is refused afterwards.

**Note of 2026-12-22**, with what is new in KMIPKit 1.2.0. The four checks of
envelope encryption (*Envelope: ...*, of the suite `data` now)
are new and pass in the six configurations, over JSON only the flexible way,
as every check that creates a key; no other row changed. Tried by hand too,
over TTLV on TLS in KMIP 2.1, and all of it works: `kmipkit rewrap-all` of 150
files, interrupted and resumed; the inventory as text, JSON, CSV and CBOM; the
metrics and traces, and the encrypted columns of a database, in each language
that has them, with the KMS key changed. The post-quantum examples need KMIP
3.0, which this server does not offer: the library refuses their first request
without sending it.

**Note of 2026-12-24**, with the released files of KMIPKit 1.3.0, tried by hand over
TTLV on TLS in KMIP 2.1:

| | |
|---|---|
| [Terraform](../terraform.md#build-and-test-it), with OpenTofu 1.13.13 | Works, all of its page, without a profile. Over JSON it needs the [profile](#its-profile). No ML-DSA nor ML-KEM ([D22](#d22-post-quantum-algorithms)) |
| [Kubernetes](../kubernetes.md#build-and-test-it) 1.37.0, the operator and the CSI provider | Works, without a profile; over JSON tried with it |
| [PKCS#11](../pkcs11.md#how-it-is-tested), a token with a PIN | Works, but the server does not check the password of a client that it knows by its certificate: any PIN is good |
| [PKCS#11](../pkcs11.md#how-it-is-tested) in `pkcs11-tool`, OpenSSL and nginx | Works: signatures, a certificate made with the key in the KMS, and TLS 1.2 and 1.3, with RSA and EC |

## Its profile

`profiles::cosmian_kms("5.30.0")`, and its equivalent in every language
([profiles](../profiles.md#in-each-language)): the settings a connection to
this server needs beyond KMIP, each with its reason. The file is
[`profiles/cosmian-kms/profile.yaml`](../../profiles/cosmian-kms/profile.yaml).
The server is recognised by the *Vendor Identification* `cosmian` and the
*Server Name* `Cosmian KMS` of its answer to *Query*, and its version by
the *Server Version* (`5.30.0`).

It is measured with 5.30.0, and 5.31.0 needs the same settings: every check of
this page that passes "only the flexible way" was made with them. A program that
uses 5.31.0 asks for it by its name, `profiles::cosmian_kms("5.30.0")`; looking
for the version `5.31.0` finds none.

| Setting | Value | Why |
|---|---|---|
| `mask_names` | `Number` | Over JSON the server refuses a mask written with names (K2 of the [discrepancies](#the-differences)). |
| `enumeration_names` | `Hexadecimal` | Over JSON it does not read the names with an underscore (`SHA_256`, D1) nor `IDPlaceholder` as an identifier (D2). |
| `extension_names` | `ByName` | *Certify* reads its own *Certificate Attributes* only by name (D5). The profile also declares the product (`vendors::cosmian` at 5.30.0). |
| `unreadable_attributes` | `Keep` | Its answers to *Get Attributes* and *Export* have attributes not as KMIP defines them (D6, D7; in 5.30.0 also D9). |
| `text_reading` | `Lenient` | It writes `SHA256` and `Invalid_Message` (K3), and tags such as `CertificateSubjectCn` (D35). The default already; the profile says it so that the default may change. |
| `negotiation` | `UnreadableIsRefusal` | It answers KMIP 3.0 in the 2.x layout (K1). The default already, as above. |

What the server adds to KMIP (its own tags and values) is in its vendor
tables: [vendors](../vendors.md).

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

A *check* is one thing tried in one configuration (KMIP version, transport and encoding). Its outcome is one of: **pass** (the server did it and the result was verified, with KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not pass that way, and passed with KMIPKit's options to adapt to a server turned on); **server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit could not write the request or read the response); **wrong result** (everything was exchanged, and the result is not what it must be); **not in this version** (KMIPKit says the request does not exist in that KMIP version, so nothing was sent); **transport error**; **not run** (it needs an option of the run or an operation of the server that is not there, and the report says which).

Each suite has its own result, of the checks that were tried: what was not run, or is not in a version of KMIP, is no failure and is in no total. The results of the suites are not added: each says something else.

Every check is tried **the standard way** first. If it does not pass, it is tried again, from the start, **the flexible way**: `EnumerationNames::Hexadecimal` (enumeration values written as numbers in JSON and XML, the other form the KMIP Profiles define), `MaskNames::Number` (masks written as their numbers instead of the names of their bits, the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read without the attributes that are not as KMIP defines them, which are kept apart), and the tags and values Cosmian KMS adds to KMIP declared and written by name. Passing either way counts as compatible, and the outcome says which; a check fails only if both ways fail, and then the outcome shown is that of the flexible way, the furthest the check got, with the standard way's failure as a note ("the standard way: ...") when it was another.

| Suite | Result | Pass | Flexible only | Fail | Not run |
|---|---:|---:|---:|---:|---:|
| `kmip` | 2577 of 3336 | 1756 | 821 | 759 | 432 |
| `vendor` | 135 of 141 | 90 | 45 | 6 | 9 |

### `kmip` in each configuration

What KMIP defines, each thing tried by itself, in each version.

| Configuration | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Transport error | Not in this version | Not run |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2.0 TTLV/TLS | 417 | 9 | 67 | 0 | 49 | 0 | 81 | 5 |
| 2.0 TTLV/HTTPS | 417 | 9 | 67 | 0 | 49 | 0 | 81 | 5 |
| 2.0 JSON/HTTPS | 36 | 387 | 68 | 1 | 50 | 0 | 81 | 5 |
| 2.1 TTLV/TLS | 424 | 11 | 78 | 0 | 57 | 0 | 53 | 5 |
| 2.1 TTLV/HTTPS | 424 | 11 | 78 | 0 | 57 | 0 | 53 | 5 |
| 2.1 JSON/HTTPS | 38 | 394 | 79 | 1 | 58 | 0 | 53 | 5 |

### `vendor` in each configuration

What a product adds to KMIP: the one that --vendor names, and no other.

| Configuration | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Transport error | Not in this version | Not run |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2.0 TTLV/TLS | 22 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| 2.0 TTLV/HTTPS | 22 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| 2.0 JSON/HTTPS | 0 | 22 | 1 | 0 | 0 | 0 | 1 | 1 |
| 2.1 TTLV/TLS | 23 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| 2.1 TTLV/HTTPS | 23 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| 2.1 JSON/HTTPS | 0 | 23 | 1 | 0 | 0 | 0 | 0 | 1 |

A check that is the evidence for two tables (for example, *Query Server Information* for the operation *Query* and for the base object *Server Information*) is counted in both, and one of `post-quantum` also in the suite it is of.

### How to read the tables

- **Claimed**: what the server's documentation says. ✅ supported, ❌ not implemented, N/A not defined in that KMIP version, — not mentioned. An empty cell: the documentation that was transcribed does not cover that KMIP version or that table, and nothing is compared.
- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did not; N/A KMIPKit does not send it in that version because the standard does not define it there; · nothing was tried, or it was not run and the list at the end says why. When the transports disagree the cell lists them.
- **Passed**: checks passed / checks run for that version, over every transport; in brackets, how many of them only the flexible way.
- **≠**: what was measured is not what is claimed (or works without being documented). Every ≠, 🔧 and ⚠️ is explained in the detail list at the end.

## 1. Operations by KMIP version

Claims from: README, "Operations by KMIP Version".

| Operation | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Activate | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-activate)) |
| Add Attribute | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-add-attribute)) |
| Adjust Attribute | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-adjust-attribute)) |
| Archive | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-archive)) |
| Cancel | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-cancel)) |
| Certify | ✅ | ✅ | ⚠️ | ⚠️ | 3/9 (3 🔧) | 3/9 (3 🔧) | ≠ | Refused by the server ([checks](#check-1-certify)) |
| Check | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-check)) |
| Create | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-create)) |
| Create Credential | — | — | N/A | N/A | – | – |  |  |
| Create Group | — | — | N/A | N/A | – | – |  |  |
| Create Key Pair | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-create-key-pair)) |
| Create Split Key | ✅ | ✅ | ⚠️ | ⚠️ | 6/15 (2 🔧) | 6/15 (2 🔧) | ≠ | Refused by the server ([checks](#check-1-create-split-key)) |
| Create User | — | — | N/A | N/A | – | – |  |  |
| Deactivate | — | — | N/A | N/A | – | – |  |  |
| Decapsulate | — | — | N/A | N/A | – | – |  |  |
| Decrypt | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-decrypt)) |
| Delegated Login | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-delegated-login)) |
| Delete Attribute | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-delete-attribute)) |
| Derive Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-derive-key)) |
| Destroy | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-destroy)) |
| Discover Versions | ✅ | ✅ | ✅ | ✅ | 6/6 | 6/6 |  |  |
| Encapsulate | — | — | N/A | N/A | – | – |  |  |
| Encrypt | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-encrypt)) |
| Export | ✅ | ✅ | 🔧 | 🔧 | 6/6 (4 🔧) | 6/6 (4 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-export)) |
| Get | ✅ | ✅ | ⚠️ | ⚠️ | 6/9 (2 🔧) | 6/9 (2 🔧) | ≠ | Refused by the server ([checks](#check-1-get)) |
| Get Attribute List | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-get-attribute-list)) |
| Get Attributes | ✅ | ✅ | 🔧 | 🔧 | 9/9 (5 🔧) | 9/9 (5 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-get-attributes)) |
| Get Constraints | N/A | ✅ | N/A | ✅ | – | 3/3 |  |  |
| Get Usage Allocation | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-get-usage-allocation)) |
| Hash | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-hash)) |
| Import | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-import)) |
| Interop | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-interop)) |
| Join Split Key | ✅ | ✅ | ⚠️ | ⚠️ | 3/12 (1 🔧) | 3/12 (1 🔧) | ≠ | Refused by the server ([checks](#check-1-join-split-key)) |
| Locate | ✅ | ✅ | ⚠️ | ⚠️ | 27/87 (8 🔧) | 30/99 (11 🔧) | ≠ | The server: [D12](#d12-locate-ignores-attributes-it-does-not-index) Locate ignores attributes it does not index |
| Log | — | — | ✅ | ✅ | 3/3 | 3/3 | ≠ |  |
| Login | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-login)) |
| Logout | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-logout)) |
| MAC | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-mac)) |
| MAC Verify | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-mac-verify)) |
| Modify Attribute | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-modify-attribute)) |
| Notify | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-notify)) |
| Obliterate | — | — | N/A | N/A | – | – |  |  |
| Obtain Lease | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-obtain-lease)) |
| PKCS#11 | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-pkcs11)) |
| Ping | — | — | N/A | ✅ | – | 3/3 | ≠ |  |
| Poll | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-poll)) |
| Process | — | — | N/A | ❌ | – | 0/6 |  | The server's design: [D25](#d25-operations-the-server-does-not-offer) Operations the server does not offer |
| Put | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-put)) |
| Query | ✅ | ✅ | ✅ | ✅ | 36/36 | 36/36 |  |  |
| Query Asynchronous Requests | — | — | N/A | ❌ | – | 0/6 |  | The server's design: [D25](#d25-operations-the-server-does-not-offer) Operations the server does not offer |
| RNG Retrieve | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |  |
| RNG Seed | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |  |
| Re-Provision | — | — | · | · | – | – |  |  |
| Re-certify | ✅ | ✅ | 🔧 | 🔧 | 3/3 (3 🔧) | 3/3 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-re-certify)) |
| Re-key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-re-key)) |
| Re-key Key Pair | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-re-key-key-pair)) |
| Recover | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-recover)) |
| Register | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-register)) |
| Revoke | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-revoke)) |
| Set Attribute | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-set-attribute)) |
| Set Constraints | N/A | ✅ | N/A | ❌ | – | 0/3 | ≠ | The server's design: [D19](#d19-set-constraints) Set Constraints |
| Set Defaults | — | — | N/A | ❌ | – | 0/6 |  | The server's design: [D25](#d25-operations-the-server-does-not-offer) Operations the server does not offer |
| Set Endpoint Role | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-1-set-endpoint-role)) |
| Sign | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-sign)) |
| Signature Verify | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-signature-verify)) |
| Validate | ✅ | ✅ | 🔧 | 🔧 | 6/6 (4 🔧) | 6/6 (4 🔧) | ≠ | Passes with the server's profile ([checks](#check-1-validate)) |

- **Modify Attribute**: The README has one row, "Set Attribute (Modify)", for *Set Attribute* and *Modify Attribute*.
- **PKCS#11**: Not in the README table; the text under it says PKCS#11 needs an HSM and a Crypto Officer, which this server does not have.

## 2. Messages: batches and the Asynchronous Indicator

Claims from: `messages.md`, "Batch semantics".

| Feature | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Batch: several operations in one message | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-2-batch-several-operations-in-one-message)) |
| Batch: ID Placeholder | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-2-batch-id-placeholder)) |
| Batch Error Continuation Option: Stop (and the default) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-2-batch-error-continuation-option-stop-and-the-default)) |
| Batch Error Continuation Option: Continue | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-2-batch-error-continuation-option-continue)) |
| Batch Error Continuation Option: Undo | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-2-batch-error-continuation-option-undo)) |
| Asynchronous Indicator: Prohibited | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-2-asynchronous-indicator-prohibited)) |
| Asynchronous Indicator: Optional | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-2-asynchronous-indicator-optional)) |
| Asynchronous Indicator: Mandatory | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-2-asynchronous-indicator-mandatory)) |
| Maximum Response Size | — | — | ✅ | ✅ | 3/3 | 3/3 | ≠ |  |
| Client Correlation Value | — | — | ✅ | ✅ | 3/3 | 3/3 | ≠ |  |
| Message Extension | — | — | ✅ | ✅ | 6/6 | 6/6 | ≠ |  |

- **Asynchronous Indicator: Mandatory**: A server without asynchronous operations cannot honour it; the check passes only if the answer is *Operation Pending*.

## 3. Connection: TLS and the network

| Connection | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| TLS 1.2 |  |  | ✅ | ✅ | 3/3 | 3/3 |  |  |
| TLS 1.3 |  |  | ✅ | ✅ | 3/3 | 3/3 |  |  |
| TLS 1.3 with X25519MLKEM768 |  |  | ✅ | ✅ | 3/3 | 3/3 |  |  |
| IPv6 |  |  | · | · | – | – |  |  |

## 4. Managed objects

Claims from: README, "Managed Objects"; `objects.md`.

| Managed object | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Certificate | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-4-certificate)) |
| Certificate Request | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ | Refused by the server ([checks](#check-4-certificate-request)) |
| Symmetric Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-4-symmetric-key)) |
| Public Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-4-public-key)) |
| Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-4-private-key)) |
| Split Key | ✅ | ✅ | ❌ | ❌ | 0/6 | 0/6 | ≠ | Refused by the server ([checks](#check-4-split-key)) |
| Secret Data | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-4-secret-data)) |
| Opaque Object | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-4-opaque-object)) |
| PGP Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-4-pgp-key)) |
| User | — | — | N/A | N/A | – | – |  |  |
| Group | — | — | N/A | N/A | – | – |  |  |
| Password Credential | — | — | N/A | N/A | – | – |  |  |
| Device Credential | — | — | N/A | N/A | – | – |  |  |
| One Time Password Credential | — | — | N/A | N/A | – | – |  |  |
| Hashed Password Credential | — | — | N/A | N/A | – | – |  |  |

- **Certificate Request**: Not in the README table; listed in `objects.md` and `formats.md`.
- **Opaque Object**: "Opaque Data" in the README.

## 5. Base objects

Claims from: README, "Base Objects".

| Base object | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Attribute | ❌ | ❌ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-attribute)) |
| Credential | ❌ | ❌ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (1 🔧) | 12/12 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-credential)) |
| Key Block | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-key-block)) |
| Key Value | ❌ | ❌ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-key-value)) |
| Key Wrapping Data | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-key-wrapping-data)) |
| Key Wrapping Specification | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-key-wrapping-specification)) |
| Server Information | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |  |
| Extension Information | ✅ | ✅ | ✅ | ✅ | 6/6 | 6/6 |  |  |
| Data | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-data)) |
| Data Length | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |  |
| Signature Data | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-signature-data)) |
| MAC Data | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-mac-data)) |
| Nonce | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-nonce)) |
| Correlation Value | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-correlation-value)) |
| Init Indicator | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-init-indicator)) |
| Final Indicator | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-final-indicator)) |
| RNG Parameters | ✅ | ✅ | ✅ | ✅ | 3/3 | 3/3 |  |  |
| Profile Information | ❌ | ❌ | · | · | – | – |  | Neither: [D26](#d26-query-returns-no-profile-validation-or-capability-information) Query returns no Profile, Validation or Capability Information |
| Validation Information | ❌ | ❌ | · | · | – | – |  | Neither: [D26](#d26-query-returns-no-profile-validation-or-capability-information) Query returns no Profile, Validation or Capability Information |
| Capability Information | ❌ | ❌ | · | · | – | – |  | Neither: [D26](#d26-query-returns-no-profile-validation-or-capability-information) Query returns no Profile, Validation or Capability Information |
| Authenticated Encryption Additional Data | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-authenticated-encryption-additional-data)) |
| Authenticated Encryption Tag | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-5-authenticated-encryption-tag)) |

- **Attribute**: The README marks the *Attribute* structure ❌ and *Vendor Attribute* (which travels in it) ✅.
- **Nonce**: The README note says the nonce is "used by symmetric encryption paths": measured as *IV/Counter/Nonce*.

## 6. Transparent key structures

Claims from: README, "Transparent Key Structures".

| Structure | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Symmetric Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-6-symmetric-key)) |
| DSA Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-6-dsa-private-key)) |
| DSA Public Key | ❌ | ❌ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-6-dsa-public-key)) |
| RSA Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-6-rsa-private-key)) |
| RSA Public Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-6-rsa-public-key)) |
| DH Private Key | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-6-dh-private-key)) |
| DH Public Key | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-6-dh-public-key)) |
| EC Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-6-ec-private-key)) |
| EC Public Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-6-ec-public-key)) |

## 7. Key format types

Claims from: `formats.md`.

| Object: Key Format Type | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Symmetric Key: Raw | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-symmetric-key-raw)) |
| Symmetric Key: Transparent Symmetric Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-symmetric-key-transparent-symmetric-key)) |
| Symmetric Key: Opaque | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-7-symmetric-key-opaque)) |
| Secret Data: Raw | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-secret-data-raw)) |
| Secret Data: Opaque | — | — | ✅ | ✅ | 3/3 | 3/3 | ≠ |  |
| RSA Private Key: PKCS#1 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-rsa-private-key-pkcs1)) |
| RSA Private Key: PKCS#8 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-rsa-private-key-pkcs8)) |
| RSA Private Key: Transparent RSA Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-rsa-private-key-transparent-rsa-private-key)) |
| RSA Public Key: PKCS#1 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-rsa-public-key-pkcs1)) |
| RSA Public Key: PKCS#8 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-rsa-public-key-pkcs8)) |
| RSA Public Key: Transparent RSA Public Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-rsa-public-key-transparent-rsa-public-key)) |
| RSA Public Key: X.509 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-rsa-public-key-x509)) |
| EC Private Key: Transparent EC Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-ec-private-key-transparent-ec-private-key)) |
| EC Private Key: PKCS#8 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-ec-private-key-pkcs8)) |
| EC Private Key: ECPrivateKey | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-ec-private-key-ecprivatekey)) |
| EC Public Key: Transparent EC Public Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-ec-public-key-transparent-ec-public-key)) |
| EC Public Key: PKCS#8 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-ec-public-key-pkcs8)) |
| EC Public Key: X.509 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-ec-public-key-x509)) |
| DSA Private Key: Transparent DSA Private Key | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-dsa-private-key-transparent-dsa-private-key)) |
| DSA Public Key: Transparent DSA Public Key | ❌ | ❌ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-dsa-public-key-transparent-dsa-public-key)) |
| Certificate: X.509 | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ | Refused by the server ([checks](#check-7-certificate-x509)) |
| Certificate Request: PKCS#10 | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ | Refused by the server ([checks](#check-7-certificate-request-pkcs10)) |
| Private Key: PKCS#12 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-private-key-pkcs12)) |
| ML-KEM Private Key: Seed Private Key | — | — | N/A | N/A | – | – |  |  |
| ML-KEM Private Key: PKCS#8 | — | — | N/A | N/A | – | – |  |  |
| ML-KEM Public Key: X.509 | — | — | N/A | N/A | – | – |  |  |
| ML-DSA Private Key: Seed Private Key | — | — | N/A | N/A | – | – |  |  |
| ML-DSA Private Key: PKCS#8 | — | — | N/A | N/A | – | – |  |  |
| ML-DSA Public Key: X.509 | — | — | N/A | N/A | – | – |  |  |
| Key Compression Type: EC Public Key Type Uncompressed | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-7-key-compression-type-ec-public-key-type-uncompressed)) |
| Key Compression Type: EC Public Key Type X9.62 Compressed Prime | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-7-key-compression-type-ec-public-key-type-x962-compressed-prime)) |

- **Symmetric Key: Transparent Symmetric Key**: `formats.md` lists only Raw for import and export; the README lists the transparent structure as supported.
- **RSA Public Key: PKCS#8**: `formats.md`: SubjectPublicKeyInfo is called PKCS#8 for public keys.
- **DSA Public Key: Transparent DSA Public Key**: `formats.md` names it as the default format; the README marks the structure ❌.
- **Private Key: PKCS#12**: `objects.md` and `_import.md`: a PKCS#12 file can be imported.
- **Key Compression Type: EC Public Key Type X9.62 Compressed Prime**: `formats.md`: any other compression gives *Key Compression Type Not Supported*.

## 8. Algorithms: symmetric key generation (Create)

Claims from: `objects.md`, `algorithms.md`, `_mac.md`.

| Key | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| AES-128 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-aes-128)) |
| AES-192 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-aes-192)) |
| AES-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-aes-256)) |
| AES-512 (for XTS) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-aes-512-for-xts)) |
| ChaCha20-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-chacha20-256)) |
| ChaCha20-Poly1305-256 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-chacha20-poly1305-256)) |
| HMAC-SHA1 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-hmac-sha1)) |
| HMAC-SHA224 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-hmac-sha224)) |
| HMAC-SHA256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-hmac-sha256)) |
| HMAC-SHA384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-hmac-sha384)) |
| HMAC-SHA512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-hmac-sha512)) |
| HMAC-SHA3-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-hmac-sha3-256)) |
| HMAC-SHA3-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-hmac-sha3-512)) |
| 3DES-168 | — | — | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌) | 2/3 | 2/3 | ≠ | The server: [D3](#d3-enumeration-names-in-json-responses-that-the-library-cannot-read) Enumeration names in JSON responses that the library cannot read |
| Camellia-256 | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-8-camellia-256)) |
| ARIA-256 | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-8-aria-256)) |
| SM4-128 | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-8-sm4-128)) |
| Twofish-256 | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-8-twofish-256)) |
| Secret Data (Create) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-8-secret-data-create)) |

- **AES-512 (for XTS)**: `algorithms.md`: AES-XTS "requires 2 keys (e.g. a double-sized key)".
- **HMAC-SHA3-256**: `_mac.md`: "keys of algorithm HMACSHA3224 to HMACSHA3512 can be created".

## 9. Algorithms: key pairs (Create Key Pair)

Claims from: `objects.md`, `algorithms.md`.

| Key pair | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| RSA-1024 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-rsa-1024)) |
| RSA-2048 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-rsa-2048)) |
| RSA-3072 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-rsa-3072)) |
| RSA-4096 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-rsa-4096)) |
| EC P-192 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ec-p-192)) |
| EC P-224 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ec-p-224)) |
| EC P-256 | ✅ | ✅ | ⚠️ | ⚠️ | 9/12 (3 🔧) | 9/12 (3 🔧) | ≠ | Neither: [D21](#d21-ec-key-pair-with-a-length-and-no-curve) EC key pair with a length and no curve |
| EC P-384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ec-p-384)) |
| EC P-521 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ec-p-521)) |
| EC secp256k1 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ec-secp256k1)) |
| EC brainpoolP256r1 | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-9-ec-brainpoolp256r1)) |
| X25519 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-x25519)) |
| X448 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-x448)) |
| Ed25519 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ed25519)) |
| Ed448 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ed448)) |
| DSA-2048 | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-9-dsa-2048)) |
| DH-2048 | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-9-dh-2048)) |
| ML-KEM-512 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ml-kem-512)) |
| ML-KEM-768 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ml-kem-768)) |
| ML-KEM-1024 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ml-kem-1024)) |
| ML-DSA-44 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ml-dsa-44)) |
| ML-DSA-65 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ml-dsa-65)) |
| ML-DSA-87 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-ml-dsa-87)) |
| SLH-DSA-SHA2-128s | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-9-slh-dsa-sha2-128s)) |

- **ML-KEM-768**: A KMIP 3.0 algorithm value: in a 2.x message it is outside the standard.
- **ML-DSA-65**: As ML-KEM.
- **SLH-DSA-SHA2-128s**: As ML-KEM.

## 10. Algorithms and modes: Encrypt and Decrypt

Claims from: `algorithms.md`, "Encryption schemes".

| Algorithm | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| AES-GCM | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ | Passes with the server's profile ([checks](#check-10-aes-gcm)) |
| AES-CBC (PKCS#5 padding) | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-10-aes-cbc-pkcs5-padding)) |
| AES-CBC (no padding) | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-10-aes-cbc-no-padding)) |
| AES-ECB | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-10-aes-ecb)) |
| AES-CTR | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-10-aes-ctr)) |
| AES-CFB | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-10-aes-cfb)) |
| AES-OFB | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-10-aes-ofb)) |
| AES-CCM | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-10-aes-ccm)) |
| AES-XTS | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-10-aes-xts)) |
| AES Key Wrap (RFC 3394) as a mode of Encrypt | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-10-aes-key-wrap-rfc-3394-as-a-mode-of-encrypt)) |
| AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-10-aes-key-wrap-with-padding-rfc-5649-as-a-mode-of-encrypt)) |
| ChaCha20-Poly1305 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-10-chacha20-poly1305)) |
| ChaCha20 | — | — | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ | Refused by the server ([checks](#check-10-chacha20)) |
| 3DES-CBC | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-10-3des-cbc)) |
| RSA-OAEP | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 15/15 (5 🔧) | 15/15 (5 🔧) | ≠ | Passes with the server's profile ([checks](#check-10-rsa-oaep)) |
| RSA PKCS#1 v1.5 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-10-rsa-pkcs1-v15)) |

## 11. Algorithms: Sign and Signature Verify

Claims from: `algorithms.md`, "Signature schemes"; `_signature.md`.

| Algorithm | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| RSASSA-PSS, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-11-rsassa-pss-sha-256)) |
| RSASSA-PSS, SHA-384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-11-rsassa-pss-sha-384)) |
| RSASSA-PSS, SHA-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-11-rsassa-pss-sha-512)) |
| RSA PKCS#1 v1.5, SHA-1 | — | — | ❌ | ❌ | 0/3 | 0/3 |  | The server: [D10](#d10-sign-with-pkcs1-v15-padding-returns-rsassa-pss) Sign with PKCS#1 v1.5 padding returns RSASSA-PSS |
| RSA PKCS#1 v1.5, SHA-256 | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ | The server: [D10](#d10-sign-with-pkcs1-v15-padding-returns-rsassa-pss) Sign with PKCS#1 v1.5 padding returns RSASSA-PSS |
| RSA PKCS#1 v1.5, SHA-384 | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ | The server: [D10](#d10-sign-with-pkcs1-v15-padding-returns-rsassa-pss) Sign with PKCS#1 v1.5 padding returns RSASSA-PSS |
| RSA PKCS#1 v1.5, SHA-512 | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ | The server: [D10](#d10-sign-with-pkcs1-v15-padding-returns-rsassa-pss) Sign with PKCS#1 v1.5 padding returns RSASSA-PSS |
| ECDSA P-256, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-11-ecdsa-p-256-sha-256)) |
| ECDSA P-384, SHA-384 | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ | The server: [D11](#d11-ecdsa-ignores-the-hashing-algorithm) ECDSA ignores the Hashing Algorithm |
| ECDSA P-521, SHA-512 | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ | The server: [D11](#d11-ecdsa-ignores-the-hashing-algorithm) ECDSA ignores the Hashing Algorithm |
| ECDSA secp256k1, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-11-ecdsa-secp256k1-sha-256)) |
| Ed25519 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-11-ed25519)) |
| Ed448 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-11-ed448)) |
| Digested Data (RSASSA-PSS, SHA-256) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-11-digested-data-rsassa-pss-sha-256)) |
| Digested Data (RSA PKCS#1 v1.5, SHA-256) | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-11-digested-data-rsa-pkcs1-v15-sha-256)) |
| Digested Data (ECDSA P-256, SHA-256) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-11-digested-data-ecdsa-p-256-sha-256)) |
| ML-DSA-65 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-11-ml-dsa-65)) |
| SLH-DSA-SHA2-128s | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-11-slh-dsa-sha2-128s)) |

- **ML-DSA-65**: A KMIP 3.0 algorithm value: in a 2.x message it is outside the standard.

## 12. Algorithms: MAC and MAC Verify

Claims from: `algorithms.md`, "Message authentication codes"; `_mac.md`.

| Algorithm | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| HMAC-MD5 | — | — | ❌ | ❌ | 0/9 | 0/9 |  | Refused by the server ([checks](#check-12-hmac-md5)) |
| HMAC-SHA1 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-12-hmac-sha1)) |
| HMAC-SHA224 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-12-hmac-sha224)) |
| HMAC-SHA256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-12-hmac-sha256)) |
| HMAC-SHA384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-12-hmac-sha384)) |
| HMAC-SHA512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-12-hmac-sha512)) |
| HMAC-SHA3-224 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-12-hmac-sha3-224)) |
| HMAC-SHA3-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-12-hmac-sha3-256)) |
| HMAC-SHA3-384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-12-hmac-sha3-384)) |
| HMAC-SHA3-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-12-hmac-sha3-512)) |
| AES-CMAC | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-12-aes-cmac)) |

## 13. Algorithms: Hash

Claims from: `algorithms.md`, "Hash functions"; `_hash.md`.

| Algorithm | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| MD5 | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-13-md5)) |
| SHA-1 | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-13-sha-1)) |
| SHA-224 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-13-sha-224)) |
| SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-13-sha-256)) |
| SHA-384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-13-sha-384)) |
| SHA-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-13-sha-512)) |
| SHA-512/224 | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-13-sha-512224)) |
| SHA-512/256 | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-13-sha-512256)) |
| SHA3-224 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-13-sha3-224)) |
| SHA3-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-13-sha3-256)) |
| SHA3-384 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-13-sha3-384)) |
| SHA3-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-13-sha3-512)) |
| RIPEMD-160 | ❌ | ❌ | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-13-ripemd-160)) |

## 14. Algorithms: Derive Key

Claims from: `algorithms.md`, "Key derivation".

| Method | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| PBKDF2, SHA-1 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-14-pbkdf2-sha-1)) |
| PBKDF2, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-14-pbkdf2-sha-256)) |
| PBKDF2, SHA-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-14-pbkdf2-sha-512)) |
| HKDF, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-14-hkdf-sha-256)) |
| HKDF, SHA-512 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-14-hkdf-sha-512)) |
| HASH, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-14-hash-sha-256)) |
| HMAC, SHA-256 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-14-hmac-sha-256)) |
| ENCRYPT | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-14-encrypt)) |
| NIST 800-108-C | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-14-nist-800-108-c)) |
| NIST 800-108-F | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-14-nist-800-108-f)) |
| NIST 800-108-DPI | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-14-nist-800-108-dpi)) |
| Asymmetric Key | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-14-asymmetric-key)) |
| AWS Signature Version 4 | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-14-aws-signature-version-4)) |

## 15. Algorithms: key wrapping (Get, Export, Register, Import)

Claims from: `algorithms.md`, "Key-wrapping schemes".

| Scheme | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| AES Key Wrap (RFC 3394) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ | Passes with the server's profile ([checks](#check-15-aes-key-wrap-rfc-3394)) |
| AES Key Wrap with Padding (RFC 5649) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ | Passes with the server's profile ([checks](#check-15-aes-key-wrap-with-padding-rfc-5649)) |
| AES-GCM | ✅ | ✅ | ❌ | ❌ | 0/12 | 0/12 | ≠ | The server: [D36](#d36-a-key-wrapped-with-aes-gcm-has-its-iv-inside) A key wrapped with AES-GCM has its IV inside |
| RSA-OAEP | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-15-rsa-oaep)) |
| RSA PKCS#1 v1.5 | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-15-rsa-pkcs1-v15)) |
| Wrapped for a cloud (RSA-OAEP, then RFC 5649) | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-15-wrapped-for-a-cloud-rsa-oaep-then-rfc-5649)) |
| Encoding Option: TTLV Encoding | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-15-encoding-option-ttlv-encoding)) |
| Wrapping Method: MAC/sign | — | — | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-15-wrapping-method-macsign)) |

## 16. Attributes

Claims from: README, "Attributes".

| Attribute | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Activation Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-activation-date)) |
| Alternative Name | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-alternative-name)) |
| Always Sensitive | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-always-sensitive)) |
| Application Specific Information | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-application-specific-information)) |
| Archive Date | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ | Refused by the server ([checks](#check-16-archive-date)) |
| Certificate Attributes | ✅ | ✅ | ❌ | ❌ | 0/9 | 0/9 | ≠ | The server: [D14](#d14-certificate-attributes-the-server-must-set-are-missing) Certificate attributes the server must set are missing |
| Certificate Length | ✅ | ✅ | 🔧 | 🔧 | 6/6 (4 🔧) | 6/6 (4 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-certificate-length)) |
| Certificate Type | ✅ | ✅ | 🔧 | 🔧 | 6/6 (4 🔧) | 6/6 (4 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-certificate-type)) |
| Certify Counter | — | — | N/A | N/A | – | – |  |  |
| Comment | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-comment)) |
| Compromise Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-compromise-date)) |
| Compromise Occurrence Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-compromise-occurrence-date)) |
| Contact Information | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-contact-information)) |
| Credential Link | — | — | N/A | N/A | – | – |  |  |
| Cryptographic Algorithm | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-cryptographic-algorithm)) |
| Cryptographic Domain Parameters | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-cryptographic-domain-parameters)) |
| Cryptographic Length | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-cryptographic-length)) |
| Cryptographic Parameters | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-cryptographic-parameters)) |
| Cryptographic Usage Mask | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-cryptographic-usage-mask)) |
| Deactivation Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-deactivation-date)) |
| Deactivation Reason | — | — | N/A | N/A | – | – |  |  |
| Decrypt Counter | — | — | N/A | N/A | – | – |  |  |
| Description | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-description)) |
| Destroy Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-destroy-date)) |
| Digest | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-digest)) |
| Digest: of the Key Material | — | — | ⚠️ | ⚠️ | 3/15 (1 🔧) | 3/15 (1 🔧) | ≠ | The server: [D33](#d33-the-digest-of-some-keys-is-not-of-their-key-material) The Digest of some keys is not of their Key Material |
| Digital Signature Algorithm | ✅ | ✅ | ❌ | ❌ | 0/6 | 0/6 | ≠ | The server: [D14](#d14-certificate-attributes-the-server-must-set-are-missing) Certificate attributes the server must set are missing |
| Encrypt Counter | — | — | N/A | N/A | – | – |  |  |
| Extractable | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-extractable)) |
| Fresh | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-fresh)) |
| Group Link | — | — | N/A | N/A | – | – |  |  |
| Initial Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-initial-date)) |
| Key Format Type | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-key-format-type)) |
| Key Value Location | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-key-value-location)) |
| Key Value Present | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-key-value-present)) |
| Last Change Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-last-change-date)) |
| Lease Time | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ | Refused by the server ([checks](#check-16-lease-time)) |
| Link | ✅ | ✅ | 🔧 | 🔧 | 12/12 (6 🔧) | 12/12 (6 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-link)) |
| Name | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-name)) |
| Never Extractable | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-never-extractable)) |
| NIST Key Type | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-nist-key-type)) |
| NIST Security Category | — | — | N/A | N/A | – | – |  |  |
| Object Class | — | — | N/A | N/A | – | – |  |  |
| Object Group | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-object-group)) |
| Object Type | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-object-type)) |
| Opaque Data Type | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ | The server: [D15](#d15-lease-time-opaque-data-type-key-value-present-key-value-location) Lease Time, Opaque Data Type, Key Value Present, Key Value Location |
| Original Creation Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-original-creation-date)) |
| PKCS#12 Friendly Name | ✅ | ✅ | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌) | ⚠️ (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS ❌) | 4/6 | 4/6 | ≠ | The server: [D4](#d4-tag-name-pkcs_12friendlyname-not-recognised) Tag name PKCS_12FriendlyName not recognised |
| Process Start Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-process-start-date)) |
| Protect Stop Date | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-protect-stop-date)) |
| Protection Level | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-protection-level)) |
| Protection Period | ✅ | ✅ | ❌ | ❌ | 0/6 | 0/6 | ≠ | The server: [D7](#d7-intervals-returned-as-long-integer) Intervals returned as Long Integer |
| Protection Storage Mask | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ | The server: [D37](#d37-protection-storage-masks-is-not-read) Protection Storage Masks is not read |
| Quantum Safe | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-quantum-safe)) |
| Random Number Generator | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-random-number-generator)) |
| Revocation Reason | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-revocation-reason)) |
| Rotate Automatic | N/A | ✅ | N/A | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | – | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-rotate-automatic)) |
| Rotate Date | N/A | ✅ | N/A | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | – | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-rotate-date)) |
| Rotate Generation | N/A | ✅ | N/A | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | – | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-rotate-generation)) |
| Rotate Interval | N/A | ✅ | N/A | ❌ | – | 0/6 | ≠ | The server: [D7](#d7-intervals-returned-as-long-integer) Intervals returned as Long Integer |
| Rotate Latest | N/A | ✅ | N/A | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | – | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-rotate-latest)) |
| Rotate Name | N/A | ✅ | N/A | ⚠️ | – | 3/9 (3 🔧) | ≠ | The server: [D8](#d8-rotate-name-must-be-a-text-string) Rotate Name must be a Text String |
| Rotate Offset | N/A | ✅ | N/A | ❌ | – | 0/6 | ≠ | The server: [D7](#d7-intervals-returned-as-long-integer) Intervals returned as Long Integer |
| Sensitive | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-sensitive)) |
| Short Unique Identifier | ✅ | ✅ | ⚠️ | ⚠️ | 3/6 (1 🔧) | 3/6 (1 🔧) | ≠ | The server: [D6](#d6-short-unique-identifier-is-a-text-string) Short Unique Identifier is a Text String |
| Sign Counter | — | — | N/A | N/A | – | – |  |  |
| Signature Verify Counter | — | — | N/A | N/A | – | – |  |  |
| State | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-state)) |
| Unique Identifier | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-unique-identifier)) |
| Usage Limits | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-usage-limits)) |
| Vendor Attribute | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 9/9 (3 🔧) | 9/9 (3 🔧) | ≠ | Passes with the server's profile ([checks](#check-16-vendor-attribute)) |
| X.509 Certificate Identifier | ✅ | ✅ | ❌ | ❌ | 0/6 | 0/6 | ≠ | The server: [D14](#d14-certificate-attributes-the-server-must-set-are-missing) Certificate attributes the server must set are missing |
| X.509 Certificate Issuer | ✅ | ✅ | ❌ | ❌ | 0/6 | 0/6 | ≠ | The server: [D14](#d14-certificate-attributes-the-server-must-set-are-missing) Certificate attributes the server must set are missing |
| X.509 Certificate Subject | ✅ | ✅ | ❌ | ❌ | 0/6 | 0/6 | ≠ | The server: [D14](#d14-certificate-attributes-the-server-must-set-are-missing) Certificate attributes the server must set are missing |

## 17. What each KMIP version defines

| Rule | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Query Operations: only operations of the version |  |  | ✅ | ✅ | 3/3 | 3/3 |  |  |
| Query Objects: only object types of the version |  |  | ✅ | ✅ | 3/3 | 3/3 |  |  |
| Get Attributes: every attribute as the version defines it |  |  | 🔧 | 🔧 | 3/3 (3 🔧) | 3/3 (3 🔧) |  | Passes with the server's profile ([checks](#check-17-get-attributes-every-attribute-as-the-version-defines-it)) |
| Links: Link (2.0, 2.1), an attribute for each type (3.0) |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-17-links-link-20-21-an-attribute-for-each-type-30)) |
| Groups: Object Group (2.0, 2.1), Group Link (3.0) |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-17-groups-object-group-20-21-group-link-30)) |
| Unique Identifier: a Name Reference (3.0) |  |  | N/A | N/A | – | – |  |  |

## 18. Changing keys and algorithms: what the server does by itself

| Behaviour | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Re-key: the Name moves to the new key |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-18-re-key-the-name-moves-to-the-new-key)) |
| Re-key: the old key still decrypts |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-18-re-key-the-old-key-still-decrypts)) |
| Re-key: a new Cryptographic Length |  |  | ❌ | ❌ | 0/3 | 0/3 |  | Refused by the server ([checks](#check-18-re-key-a-new-cryptographic-length)) |
| Locate by Name and State: the key in use after Re-key |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-18-locate-by-name-and-state-the-key-in-use-after-re-key)) |
| Locate by Rotate Name and Rotate Latest |  |  | N/A | ❌ | – | 0/3 |  | The server: [D8](#d8-rotate-name-must-be-a-text-string) Rotate Name must be a Text String |
| Batch: Decrypt with Ephemeral, then Encrypt of its output |  |  | ❌ | ❌ | 0/3 | 0/3 |  | The server: [D27](#d27-data-naming-an-earlier-output-is-encrypted-as-bytes) Data naming an earlier output is encrypted as bytes |
| Replacement links written by the client |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-18-replacement-links-written-by-the-client)) |
| Rotate Automatic: a short interval rotates the key |  |  | N/A | ❌ | – | 0/3 |  | The server's configuration: [D28](#d28-rotate-automatic-does-nothing-by-default) Rotate Automatic does nothing by default |
| Quantum Safe: AES-128 for 13 years is refused (QS-M-2) |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-18-quantum-safe-aes-128-for-13-years-is-refused-qs-m-2)) |
| Opaque Object: Last Change Date follows a change |  |  | ❌ | ❌ | 0/3 | 0/3 |  | The server: [D29](#d29-register-leaves-no-last-change-date) Register leaves no Last Change Date |
| Protect Stop Date: past it, Encrypt is refused |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-18-protect-stop-date-past-it-encrypt-is-refused)) |
| Set Constraints: a Create outside them is refused |  |  | N/A | ❌ | – | 0/3 |  | The server's design: [D19](#d19-set-constraints) Set Constraints |
| Application Specific Information: two instances in one Create |  |  | ❌ | ❌ | 0/3 | 0/3 |  | The server: [D30](#d30-two-application-specific-information-in-one-request-are-refused) Two Application Specific Information in one request are refused |
| Application Specific Information: 1024 characters of Application Data |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-18-application-specific-information-1024-characters-of-application-data)) |
| Application Specific Information: in the common attributes of Create Key Pair |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-18-application-specific-information-in-the-common-attributes-of-create-key-pair)) |
| Application Specific Information: kept by Register |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-18-application-specific-information-kept-by-register)) |
| Application Specific Information: Re-key gives it to the new key |  |  | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-18-application-specific-information-re-key-gives-it-to-the-new-key)) |

## 19. What Cosmian KMS adds to KMIP

Claims from: `algorithms.md`, "Encryption schemes", "Message authentication codes" and "Key-wrapping schemes"; `objects.md` and `_import.md`.

| What it adds | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Certify: the subject in its Certificate Attributes | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-certify-the-subject-in-its-certificate-attributes)) |
| Vendor Attribute: requested_validity_days | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-vendor-attribute-requested_validity_days)) |
| Vendor Attribute: x509-extension | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-vendor-attribute-x509-extension)) |
| Import: a PKCS#12 with its password in the link | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-import-a-pkcs12-with-its-password-in-the-link)) |
| Vendor Attribute: tag | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-vendor-attribute-tag)) |
| Opaque Data Type: Vendor | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-opaque-data-type-vendor)) |
| Recommended Curve: Curve Ed25519 and Curve Ed448 | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-recommended-curve-curve-ed25519-and-curve-ed448)) |
| AES-GCM-SIV | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-aes-gcm-siv)) |
| AES-GMAC, the IV before the tag | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-aes-gmac-the-iv-before-the-tag)) |
| RSA-OAEP with AES-128-GCM (hybrid) | ✅ | ✅ | ❌ | ❌ | 0/3 | 0/3 | ≠ | The server: [D20](#d20-rsa-oaep-with-aes-128-gcm-through-encrypt) "RSA-OAEP with AES-128-GCM" through Encrypt |
| ECIES (NIST curves) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-ecies-nist-curves)) |
| Salsa sealed box (X25519) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 6/6 (2 🔧) | 6/6 (2 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-salsa-sealed-box-x25519)) |
| Key wrapping: AES-GCM, the IV inside the wrapped key | — | — | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 12/12 (4 🔧) | 12/12 (4 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-key-wrapping-aes-gcm-the-iv-inside-the-wrapped-key)) |
| Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP) | ✅ | ✅ | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | 3/3 (1 🔧) | 3/3 (1 🔧) | ≠ | Passes with the server's profile ([checks](#check-19-key-wrapping-rsa-aes-ckm_rsa_aes_key_wrap)) |

- **Import: a PKCS#12 with its password in the link**: `_import.md`: a PKCS#12 file can be imported.
- **AES-GCM-SIV**: Not a KMIP block cipher mode: sent as Cosmian's extension value.
- **RSA-OAEP with AES-128-GCM (hybrid)**: `algorithms.md`, "RSA OAEP AES 128 GCM": selected with an RSA key and *Cryptographic Algorithm* AES.
- **Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP)**: `algorithms.md`: selected with an RSA key and *Padding Method* None.

## 20. The cases in files

| Where they are | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Those of the product |  |  | N/A | 🔧 (TTLV/TLS ✅, TTLV/HTTPS ✅, JSON/HTTPS 🔧) | – | 3/3 (1 🔧) |  | Passes with the server's profile ([checks](#check-20-those-of-the-product)) |
| Those of --vendor-cases |  |  | · | · | – | – |  |  |

<!-- End of the tables of the report. -->

## The differences

Analysis of the results above, which `kmipkit-verify`
(`verifications/runners/rust`) generates. What to do
about each discrepancy is in [what to change, and where](#what-to-change-and-where).

- Server: Eviden KMS 5.31.0 (Docker image, non-FIPS build, mutual TLS), ports
  5696 (TTLV over TLS) and 9998 (HTTPS, path `/kmip`, TTLV and JSON).
- Client: KMIPKit `master`, KMIP 2.0 and 2.1. First run on 2026-12-07 at commit
  `07c14b1`; run again on 2026-12-08 with every check tried two ways (below),
  and on 2026-12-09 with masks written by name by default (K2). Those runs were of
  5.30.0, and so are the texts quoted below unless they say 5.31.0; the last one,
  whose results are above, is of 5.31.0, on 2026-12-30.
- Claims: `README.md` and `documentation/docs` of <https://github.com/Cosmian/kms>
  at tag `5.30.0`, read on 2026-12-07.
- Standards: the OASIS documents in `KMIP-Docs/`: *KMIP Specification* 2.0 and
  2.1 ("Spec 2.0", "Spec 2.1") and *KMIP Profiles* 2.1 ("Profiles 2.1"). Every
  section cited below was opened and read; quotations are literal.

### How to read this document

Each discrepancy has: what happens, how to reproduce it (the row and check of
the tables; [every check](#every-check), at the end, has what was sent), the evidence,
what the standard says, and a verdict. The verdicts:

| Verdict | Meaning |
|---|---|
| **KMIPKit** | The library does not follow the standard. |
| **Eviden KMS** | The server does not follow the standard. |
| **Eviden KMS README** | The server behaves coherently; its documentation claims something else. |
| **Ambiguous** | The standard allows both readings, or says nothing. |
| **Undetermined** | Not enough evidence to decide. |

"Verified" means the suite (or a hand-made request, when said) showed it
against the running server. "Inferred" means it was deduced from an error
message or from Cosmian's sources and not isolated by a check of its own.

### Headline

628 checks in each of six configurations. Every check is tried
**the standard way** (KMIPKit as it is by default, strictly what KMIP says)
and, if that does not pass, **the flexible way**: with the library's options
to adapt to a server turned on (`EnumerationNames::Hexadecimal`,
`MaskNames::Number`, `UnreadableAttributes::Keep`, Cosmian's own items
declared and written by name). Passing either way counts as compatible; a
check fails only if both ways fail, and the report then shows the flexible
way's outcome (what the server does once it can read the request), with the
standard way's failure as a note. Checks that pass, from the run that
generated the results report (in brackets, how many of them only the
flexible way):

| | TTLV/TLS | TTLV/HTTPS | JSON/HTTPS |
|---|---:|---:|---:|
| KMIP 2.0 | 427 (9) | 427 (9) | 424 (383) |
| KMIP 2.1 | 436 (11) | 436 (11) | 433 (390) |

A check that does not pass is not necessarily a defect: of the 134 that do not
pass in KMIP 2.1 over TTLV, most are features Cosmian documents as missing
(clean refusals), and the rest are the discrepancies below. Another 53 are things
KMIP 2.1 does not define (most of them, of 3.0), and are not counted. After the run, a *Locate* with no attributes shows no
object of the suite left on the server.

- **TTLV (both transports).** Everything Cosmian documents as supported was
  exercised. The library and the server understand each other on every
  operation; the checks that do not pass are server behaviours listed below
  (D6 to D30), features Cosmian documents as missing, and things KMIP 2.x does
  not define. TTLV over TLS and TTLV over HTTPS give identical results.
- **JSON.** Out of the box the library's JSON is of little use against this
  server: the server does not read masks written by name (K2), which nearly
  every check sends when it creates a key, nor the standard enumeration names
  that contain an underscore (D1), and those are everywhere (`PKCS_8`,
  `SHA_256`, `X_509`, `P_256`, `HMAC_SHA256`). The flexible way, with masks and
  enumerations written as numbers (`MaskNames::Number`,
  `EnumerationNames::Hexadecimal`), brings the results close to TTLV; what
  remains is D3 and D4. D5 goes away when Cosmian's tag is written by name.
- **No library defect that violates the standard was found.** Every "library
  error" in the results is the library refusing a response that the standard
  does not allow: the two in the report are a JSON name of D3, and the standard
  way meets D6 and D7 too (the notes "the standard way: library error...");
  with `UnreadableAttributes::Keep` the library reads the rest of such a
  response, which is what makes *Export* and a full *Get Attributes* pass the
  flexible way in every configuration. Two documentation issues in the
  library are in [Library findings](#library-findings).
- Operations Cosmian marks as unsupported answer with a clean *Operation Not
  Supported* in every configuration (list in
  [Consistent with the documentation](#consistent-with-the-documentation)).

### Summary of verdicts

| # | Discrepancy | Encodings | Verdict |
|---|---|---|---|
| D1 | JSON requests: standard enumeration names with an underscore are rejected | JSON | **Eviden KMS** |
| D2 | JSON requests: *Unique Identifier* enumeration `IDPlaceholder` taken as an identifier text | JSON | **Eviden KMS** |
| D3 | JSON responses: enumeration names the library cannot read (`PKCS1v15`, `CURVEED25519`, `OpenPgpSecretKey`, *Opaque Data Type*) | JSON | **Eviden KMS** (one part: **KMIPKit**, minor) |
| D4 | JSON requests: tag name `PKCS_12FriendlyName` not recognised | JSON | **Eviden KMS** |
| D5 | JSON requests: Cosmian's extension structure for *Certify* not recognised by its hexadecimal tag | JSON | **Eviden KMS** (determined on 2026-12-08, see D5) |
| D6 | *Short Unique Identifier* returned as a Text String | all | **Eviden KMS** |
| D7 | *Protection Period*, *Rotate Interval*, *Rotate Offset* returned as Long Integer | all | **Eviden KMS** |
| D8 | *Rotate Name* must be a Text String, and equal to the key's identifier | all | **Eviden KMS** (the Text String, fixed in 5.31.0) / **Ambiguous** (the rule on its value, which the standard lets a server have) |
| D9 | KMIP 2.1 attributes in KMIP 2.0 responses (*Rotate Generation* and others) | all | **Eviden KMS** (fixed in 5.31.0) |
| D10 | *Sign* with *Padding Method* PKCS1 v1.5 returns an RSASSA-PSS signature | all | **Eviden KMS** |
| D11 | ECDSA *Sign* ignores the *Hashing Algorithm* | all | **Eviden KMS** |
| D12 | *Locate* ignores most attributes and returns objects that do not match | all | **Eviden KMS** |
| D13 | *Certify* does not read the standard certificate attributes | all | **Eviden KMS** |
| D14 | Certificate attributes the server must set are missing | all | **Eviden KMS** and **Eviden KMS README** |
| D15 | *Lease Time*, *Opaque Data Type*, *Key Value Present*, *Key Value Location* not returned | all | **Eviden KMS** (*Opaque Data Type*) / **Eviden KMS README** |
| D16 | *Asynchronous Indicator* Mandatory is answered synchronously | all | **Eviden KMS** (fixed in 5.31.0) |
| D17 | *Get* of a Deactivated key is denied | all | **Ambiguous** (documented server policy) |
| D18 | Split keys: only XOR, parts cannot be read, *Register* refused | all | **Eviden KMS README** |
| D19 | *Set Constraints* needs a "Crypto Officer" that the documentation says is optional | all | **Eviden KMS README** |
| D20 | "RSA-OAEP with AES-128-GCM" through *Encrypt* fails | all | **Eviden KMS README** |
| D21 | *Create Key Pair* EC, length 256, no curve: returns an X25519 key | all | **Ambiguous** |
| D22 | Post-quantum algorithms need KMIP 3.0 values inside 2.x messages | all | **Eviden KMS** (extension) |
| D23 | *NIST Key Type* and *Rotate Automatic* cannot be added to an existing object | all | **Ambiguous** (a restriction the standard permits; no longer checked) |
| D24 | Smaller differences with the documentation (ChaCha20 nonce, 3DES, X.509 public keys, Certificate Request, *Ping*, *Log*) | all | **Eviden KMS README** |
| D27 | *Data* naming an earlier output of the batch is encrypted as the bytes of the enumeration | all | **Eviden KMS** |
| D28 | *Rotate Automatic* does nothing unless the server is started with its rotation task | all | **Eviden KMS** (configuration) |
| D29 | *Register* leaves no *Last Change Date* | all | **Eviden KMS** |
| D30 | Two *Application Specific Information* in one request are refused | all | **Eviden KMS** |
| D31 | Over HTTPS, the connection is closed after a *Validate* that answers Invalid | HTTPS | **Ambiguous** (HTTP allows it) |
| D32 | *Re-certify* deactivates the old certificate | all | **Ambiguous** |
| D33 | The *Digest* of AES and RSA keys it makes, and of those it keeps wrapped, is not of their *Key Material* | all | **Eviden KMS** |
| D34 | An EC key that is registered or imported is said to be of ECDH | all | **Eviden KMS** |
| D35 | JSON responses: tags of a certificate in another case (`CertificateSubjectCn`) | JSON | **Eviden KMS** (read from KMIPKit 1.5.0 on) |
| D36 | A key wrapped with AES-GCM has its IV inside, and that of *Key Wrapping Data* is not read | all | **Eviden KMS** |
| D37 | *Protection Storage Masks* is not read, so that a *Create* that has it is refused | all | **Eviden KMS** |
| K1-K3 | Deviations known before this work | | **Eviden KMS** (already handled) |

### What Cosmian answered

The discrepancies were reported in
<https://github.com/Cosmian/kms/issues/1674>. Cosmian's answer, read on
2026-12-08: nothing in it says the client is wrong; most points are accepted
as defects of the server and tracked in issues of their own, and a few are
said to be intended. 5.31.0 has the first fixes: D9, D16, the structure of D8, and of
D24 the public keys in X.509, the DSA public key and the link to the public key of a
PKCS#12 archive. The rest was measured again with it, and is as it was.

| # | Cosmian's answer | Tracked in |
|---|---|---|
| D1, D2, D4, D5 | Defects; reading the standard names and the hexadecimal tag will be added | [#1681](https://github.com/Cosmian/kms/issues/1681) |
| D3 | Defect; the responses change one release after the requests | [#1687](https://github.com/Cosmian/kms/issues/1687) |
| D6, D7 | Defects | [#1650](https://github.com/Cosmian/kms/issues/1650) |
| D8 | The Text String: a defect, fixed on `develop` ([#1645](https://github.com/Cosmian/kms/issues/1645), [PR #1654](https://github.com/Cosmian/kms/pull/1654)). The value equal to the *Unique Identifier*: intended | none for the rule |
| D9, D16 | Defects; *Asynchronous Indicator* Mandatory will be refused. Both fixed in 5.31.0 | [#1683](https://github.com/Cosmian/kms/issues/1683), [PR #1701](https://github.com/Cosmian/kms/pull/1701) |
| D10, D11 | Defects, cause found | [#1679](https://github.com/Cosmian/kms/issues/1679) |
| D12 | Defect; *Locate* will first refuse what it cannot filter by, then filter | [#1680](https://github.com/Cosmian/kms/issues/1680) |
| D13, D14 | Defects | [#1682](https://github.com/Cosmian/kms/issues/1682), [#1650](https://github.com/Cosmian/kms/issues/1650) |
| D15 | *Lease Time*: intended, the documentation will say it is not supported. The others: with D14 | [#1677](https://github.com/Cosmian/kms/issues/1677), [#1682](https://github.com/Cosmian/kms/issues/1682) |
| D17 | Intended and documented | none |
| D18 | Polynomial split keys are being implemented; a share that cannot be read and the refusal of *Register* are intended | [PR #1594](https://github.com/Cosmian/kms/pull/1594) |
| D19, D22 | Intended; the documentation will be corrected | [#1677](https://github.com/Cosmian/kms/issues/1677) |
| D20 | The documentation is out of date; the error will change | [#1677](https://github.com/Cosmian/kms/issues/1677), [#1686](https://github.com/Cosmian/kms/issues/1686) |
| D21 | Defect; the NIST curve will be inferred from the length | [#1685](https://github.com/Cosmian/kms/issues/1685) |
| D23 | *Rotate Automatic*: intended. *NIST Key Type*: under review | [#1677](https://github.com/Cosmian/kms/issues/1677), [#1686](https://github.com/Cosmian/kms/issues/1686) |
| D24 | ChaCha20 nonce: defect ([#1685](https://github.com/Cosmian/kms/issues/1685)). X.509 public key, DSA public key, the public key of a PKCS#12: defects ([#1684](https://github.com/Cosmian/kms/issues/1684)). *Signature Verify* with a certificate, MAC/sign wrapping: defects ([#1686](https://github.com/Cosmian/kms/issues/1686)). 3DES lengths, Certificate Request, *Ping* and *Log*: intended or documentation ([#1677](https://github.com/Cosmian/kms/issues/1677)) | as said |

D34 and D36 were found later. They are tracked in
[#1934](https://github.com/Cosmian/kms/issues/1934) and
[#1935](https://github.com/Cosmian/kms/issues/1935).

Reading the answer against the standard changed this document and the suite
in four places, where the report had asked for more than the standard does:

- **D8, the value of *Rotate Name*.** The standard lets a server have rules
  for it. The suite still tries a name of its own first and, the flexible way,
  sets the *Unique Identifier* of the object as its *Rotate Name* with *Add
  Attribute*. Against the `develop` image of 2026-12-08 that passes over TTLV
  and JSON; *Create* cannot follow the rule, since the identifier is the
  server's to choose.
- **D15, *Lease Time*.** The rules table says "SHALL always have a value: No";
  this document and the issue said otherwise. A server without *Obtain Lease*
  now gets "server refuses Obtain Lease" in that row, not "wrong result".
- **D23.** The suite no longer tries *Add Attribute* with *NIST Key Type* or
  *Rotate Automatic*.
- **D24, 3DES.** The suite asks for 168 bits, the length of the test cases of
  the standard, and the server creates the key.

---

### JSON encoding

#### D1. Standard enumeration names with an underscore are rejected

**What happens.** A JSON request whose enumeration value is written with the
name the Profiles prescribe is refused when that name contains an underscore.
The same value without the underscore, as a hexadecimal string or as a number,
is accepted.

**Reproduction.** Any check over `JSON/HTTPS` that uses such a value; the
smallest is row *Hash*, check *SHA-256*. By hand (verified with `curl`), a
*Hash* request with `{"tag":"HashingAlgorithm","type":"Enumeration","value":X}`:

| `value` | Answer |
|---|---|
| `"SHA_256"` | refused |
| `"SHA256"` | Success |
| `"0x00000006"` | Success |
| `6` | Success |

**Evidence.** Result of the check: `server refuses Hash: Unknown Enumeration:
Unknown enumeration value: "SHA_256" for HashingAlgorithm`. Server log:

```
ERROR kmip: crate/server/src/routes/kmip/handlers.rs:341: fn_name="handle_ttlv" Failed to process request: Unknown enumeration value: "SHA_256" for HashingAlgorithm user="kmipkit" tag="RequestMessage"
ERROR kmip: crate/server/src/routes/kmip/handlers.rs:341: fn_name="handle_ttlv" Failed to process request: Unknown enumeration value: "PKCS_11" for OperationEnumeration user="kmipkit" tag="RequestMessage"
```

Names seen rejected in the run: `PKCS_1`, `PKCS_8`, `PKCS_10`, `PKCS_11`,
`PKCS_12`, `X_509`, `SHA_1`, `SHA_224`, `SHA_256`, `SHA_384`, `SHA_512`,
`SHA3_256` (and the other SHA-3 names), `P_256` (and the other curves),
`HMAC_SHA256` (and the other HMAC names), `DES3`... `PolynomialSharingGF2_8`,
`ML_KEM_768`, `ML_DSA_65`, `SLH_DSA_SHA2_128s`.

**Effect.** It was the largest single cause of failures: in the run of
2026-12-08, when masks were still written as numbers, about 220 checks passed
over JSON the standard way and about 395 counting the flexible way, whose main
difference was how enumerations are written. Since masks are written by name
by default (K2), nearly every JSON check fails the standard way before it
reaches D1 (32 pass in KMIP 2.0, 34 in 2.1); the flexible way gives the same
394 and 400 as before.

**Standard.** Profiles 2.1 §5.5.1.1 "Normalizing Names": "KMIP text values of
Tags, Types and Enumerations SHALL be normalized to create a 'CamelCase'
format"; its rules include "Replace remaining non-word chars (except
whitespace) with underscore." `SHA-256` therefore normalizes to `SHA_256` and
`PKCS#8` to `PKCS_8`. Profiles 2.1 §5.5.1.6.7 (Enumeration): "For JSON, value
may contain: Number representing the enumeration 32-bit unsigned big-endian
value; Hex string representation of 32-bit unsigned big-endian value; CamelCase
of the enum text". The three forms are equally valid; the server reads the
first two and, of the third, only the names without an underscore.

**Verdict: Eviden KMS.** The library writes the name the Profiles prescribe.
The table of `docs/interop.md` says of this server "The encoders write the
normalized name, which the server accepts"; that sentence is wrong for every
name with an underscore (see [Library findings](#library-findings)).

#### D2. `IDPlaceholder` in a batch is taken as the text of an identifier

**What happens.** A batch *Create*, *Activate*, *Get* in which the second and
third items carry the *Unique Identifier* as the Enumeration value *ID
Placeholder* fails over JSON at *Activate*. The same batch works over TTLV,
over JSON when the *Unique Identifier* is left out, and over JSON when the
enumeration is written as the number 1 (the flexible way).

**Reproduction.** Row *Batch: ID Placeholder*, checks *written as the Unique
Identifier Enumeration value ID Placeholder* and *by leaving the Unique
Identifier out*.

**Evidence.** `server refuses Activate: Object Not Found: object not found for
identifier IDPlaceholder` in KMIP 2.0 and 2.1 over `JSON/HTTPS`; pass in the
other six configurations; the "by leaving out" check passes in all eight.
Server log:

```
ERROR kmip: crate/server/src/core/operations/message.rs:649: fn_name="process_message" Operation processing failed: Object_Not_Found: object not found for identifier IDPlaceholder user="kmipkit" tag="RequestMessage"
```

The library sends
`{"tag":"UniqueIdentifier","type":"Enumeration","value":"IDPlaceholder"}`.

**Standard.**
- Spec 2.1 §4.58 "Unique Identifier", Table 145: the value is a Text String, an
  Enumeration or an Integer. Spec 2.0 §4.51 says the same.
- Spec 2.1 §11.58 "Unique Identifier Enumeration" (Spec 2.0 §11.56): *ID
  Placeholder* is value 1.
- Spec 2.1 §6.1 (each operation with an identifier, for example §6.1.1
  *Activate*): "If omitted, then the ID Placeholder value is used by the server
  as the Unique Identifier." Both forms are therefore standard in 2.0 and 2.1.
  (KMIP 3.0 removes the omission and keeps the enumeration.)
- Profiles 2.1 §5.5.1.1: "ID Placeholder" normalizes to `IDPlaceholder`; there
  is no non-word character, so there is no other spelling.

**Verdict: Eviden KMS.** The request is correct. The server reads the
enumeration by number and not by name: for this tag its JSON reader appears to
take a name as the identifier itself, ignoring `"type":"Enumeration"`. It
is a different defect from D1 (the name has no underscore). Verified by hand
with `curl`: the same batch with `"value":"0x00000001"` answers Success.

#### D3. Enumeration names in JSON responses that the library cannot read

*Whose:* the server. *Rows:* 8 3DES-168.

**What happens.** Five responses carry an enumeration written with a name that
is neither the normalized one nor a hexadecimal string. The library reports
`the response is not valid KMIP JSON` and the check is counted as "library
error" (the response cannot be read).

| Where | Name sent by the server | Normalized name | Check |
|---|---|---|---|
| *Padding Method* in *Key Wrapping Data* | `PKCS1v15` | `PKCS1V1_5` | Key wrapping, *RSA PKCS#1 v1.5*, *Get wrapped* |
| *Recommended Curve* of an Ed25519 or Ed448 public key | `CURVEED25519`, `CURVEED448` | none: Cosmian extension values | Key pairs, *Ed25519* and *Ed448*; *Sign*, *Ed25519* and *Ed448* |
| *Key Format Type* of a PGP key | `OpenPgpSecretKey` | none: not a name of Spec 2.1 §11.25 "Key Format Type Enumeration" | Managed objects, *PGP Key* |
| *Opaque Data Type* | a name | none: Spec 2.1 §11.35 defines no values, only extensions | Managed objects, *Opaque Object* |
| *Cryptographic Algorithm* of a 3DES key | `THREE_DES` | `DES3`, which the server refuses in a request (D1) | Symmetric key generation, *3DES-168* |

**Evidence.** For example `library error at Get: the response cannot be read:
the response is not valid KMIP JSON:
ResponseMessage/BatchItem/ResponsePayload/PGPKey/KeyBlock/KeyFormatType:
unknown value "OpenPgpSecretKey"`, and `.../OpaqueObject/OpaqueDataType: no
enumeration names are known for this tag`. Over TTLV the same checks pass,
which shows the values themselves are readable. The first two rows and the last are visible only the flexible way,
because the standard way the request already fails with D1.

**Standard.** Profiles 2.1 §5.5.1.6.7: an enumeration is a number, a
hexadecimal string or its normalized name. Profiles 2.1 §5.5.1.1 gives `PKCS1V1_5` for "PKCS1 v1.5"
(rule on decimals and rule on non-word characters). A value that has no name in
the specification (an extension) can only travel as a hexadecimal string.

**Verdict: Eviden KMS** for the five. The library's tolerance for names that
differ only in underscores (K3) does not cover them: `PKCS1v15` differs from
`PKCS1V1_5` in letter case too. One point for **KMIPKit**, minor: in Rust the
failure was a variant of the transport's error (`transport::Error::Encoding`)
although the exchange worked and the message arrived whole. Its kind,
`ErrorKind::InvalidResponse`, is right, and is what the other languages get;
the verification classifies by the kind since 2026-12-09, so the five reports
say the same. Resolved: the client reports it as
`Error::DecodeText`, with the other responses that cannot be read, and its
text reads `the response is not valid KMIP JSON: ...` instead of
`not a KMIP message: ...`; the results of the run of 2026-12-09 at 17:20
UTC show the new text, with the same outcomes as the run before it.

**Update, 2026-12-27.** From KMIPKit 1.5.0 on, a name is read in any case and with
or without underscores, so `PKCS1v15` is read, and the row *RSA PKCS#1 v1.5* of key
wrapping passes. `THREE_DES` is another name, and still is not.

#### D4. Tag name `PKCS_12FriendlyName` not recognised

*Whose:* the server. *Rows:* 16 PKCS#12 Friendly Name.

**What happens.** Over JSON, *Add Attribute* with *PKCS#12 Friendly Name* is
refused, and a *Create* carrying it succeeds but the attribute is not stored.

**Reproduction.** Attributes, row *PKCS#12 Friendly Name*, checks *set on an
existing object and read back* and *set with Create and read back*, over
`JSON/HTTPS`, the standard way and the flexible way. Over TTLV both pass.

**Evidence.** ``server refuses Add Attribute: Invalid Message: unknown variant
`PKCS_12FriendlyName`, expected one of `ActivationDate`, `AlternativeName`,
...``; at *Get Attributes*: `Invalid Message: data did not match any variant of
untagged enum AttributeReference`.

**Standard.** Profiles 2.1 §5.5.1.1: "PKCS#12 Friendly Name" normalizes to
`PKCS_12FriendlyName` (the `#` becomes an underscore).

**Verdict: Eviden KMS.** Same root as D1, on a tag instead of an enumeration.
Silently dropping the attribute at *Create* is the worse half.

#### D5. Cosmian's *Certificate Attributes* structure over JSON

**What happens.** *Certify* needs the subject inside a vendor structure (D13).
Over TTLV the suite sends it with Cosmian's extension tag and it works. Over
JSON with enumerations as numbers and the tag in hexadecimal the same request
is refused with "the subject name is not found in the attributes"; with the
tag written by name (the flexible way) it passes; the standard way it fails
earlier (K2, the mask of the key pair, or D1, `X_509`). Every
check that needs a certificate made by the server fails over JSON for this
reason (*Certify*, *Re-certify*, *Validate*, attributes of a certified
certificate).

**Evidence.** Row *Certify*, check *a public key, subject in Cosmian's
Certificate Attributes structure*: pass over TTLV; over JSON, refused with the
tag in hexadecimal (run of 2026-12-07) and pass with it by name (the flexible
way, run of 2026-12-08).
The library writes an unknown tag in JSON as a hexadecimal string, as Profiles
2.1 §5.5.1.6 shows (`{"tag": "0x54FFFF", "name":"SomeExtension", ...}`);
Cosmian's documentation writes this structure by name
(`"CertificateAttributes"`).

**Verdict: Undetermined (inferred).** The likely cause is that the server's
JSON reader does not match the hexadecimal tag with its own extension. No check
sends the name instead, because the library has no name for a vendor tag and
the suite does not write tags by hand. Since the structure is itself outside
the standard (D13), the standard does not decide it.


**Update, 2026-12-08: determined. Verdict: Eviden KMS.** With the tables of
`vendors/cosmian/` the library can write the tag by name
(`ExtensionNames::ByName`), and the test
`cosmian_takes_and_gives_its_own_items` of `tests/interop.rs` sends the same
*Certify* both ways over JSON/HTTPS: with `"tag":"CertificateAttributes"` it
is performed, with `"tag":"0x540001"` it is refused with the message above.
The server does not match the hexadecimal form of its own tag, which is the
form Profiles 2.1 §5.5.1.6 gives for a tag without a normalized name. The
check of this suite still sends hexadecimal, so its row is unchanged.

---

### Wire format, every encoding

#### D6. *Short Unique Identifier* is a Text String

*Whose:* the server. *Rows:* 16 Short Unique Identifier.

**What happens.** The server returns the attribute *Short Unique Identifier* as
a Text String. The library refuses the whole response.

**Reproduction.** Row *Export*, check *a symmetric key with its attributes, as
the library reads it*; row *Get Attributes*, check *all attributes, as the
library reads them*; Attributes, row *Short Unique Identifier*. Each has a
twin check that reads the response tolerantly and passes.

**Evidence.** `library error at Export: the response cannot be read: Short
Unique Identifier must be a Byte String, found a Text String`, the standard
way, over TTLV. Since 2026-12-09 the report shows it as the note "the standard
way: ...": the flexible way keeps the attribute apart
(`UnreadableAttributes::Keep`), so *Export* and *Get Attributes* pass that
way, and the check of row *Short Unique Identifier* that asks for the
attribute itself finds nothing ("wrong result: Get Attributes returns
None").

**Effect.** With this server, `client.export(..)` and `client.get_attributes(..)`
without a list of attributes cannot be used: every object has the attribute.
Asking for named attributes works.

**Standard.** Spec 2.1 §4.56 "Short Unique Identifier": "The Short Unique
Identifier SHOULD be generated as a SHA-256 hash of the Unique Identifier and
SHALL be a 32 byte byte string." Spec 2.0 §4.49 says the same.

**Verdict: Eviden KMS.**

#### D7. Intervals returned as Long Integer

*Whose:* the server. *Rows:* 16 Protection Period; 16 Rotate Interval; 16 Rotate Offset.

**What happens.** *Protection Period*, *Rotate Interval* and *Rotate Offset*
are accepted from the client as Interval and returned as Long Integer.

**Reproduction.** Attributes, rows *Protection Period*, *Rotate Interval*,
*Rotate Offset*, both checks of each.

**Evidence.** `library error at Get Attributes: the response cannot be read:
Protection Period must be a Interval, found a Long Integer` (the same for the
other two, in KMIP 2.1), the standard way. The report shows it as the note
"the standard way: ..." next to the flexible way's outcome, "wrong result:
Get Attributes does not return the attribute": kept apart, it is not among
those read.

**Standard.** Spec 2.1 §4.43 (*Protection Period*), §4.51 (*Rotate Interval*)
and §4.54 (*Rotate Offset*) give the type Interval. Spec 2.0 §4.43 for
*Protection Period*; the two rotation attributes do not exist in 2.0.

**Verdict: Eviden KMS.**

#### D8. *Rotate Name* must be a Text String

*Whose:* the server. *Rows:* 16 Rotate Name; 18 Locate by Rotate Name and Rotate Latest.

**What happens.** A *Create* or *Add Attribute* with *Rotate Name* as the
structure of KMIP 2.1 is refused while parsing. Written as a Text String (the
KMIP 3.0 form) it is parsed, and then refused unless it equals the key's own
*Unique Identifier*.

**Reproduction.** Attributes, row *Rotate Name*, the three checks (KMIP 2.1).

**Evidence.**

```
WARN kmip: crate/server/src/routes/kmip/handlers.rs:636: fn_name="error_response_bytes" major=2 minor=1 batch_count=1 Failed to process KMIP request: Failed to parse RequestMessage: deserialize_str: expected a TextString value in TTLV; tag='RotateName' actual=Structure
```

and, as a Text String: `server refuses Create: Invalid Field: Invalid Request:
Create: rotate_name ('kmipkit-interop-rotated') must equal the key's
unique_identifier ('<id>') — set the key ID to the keyset name at creation
time`.

**Standard.** Spec 2.1 §4.53 "Rotate Name", Table 135: a Structure with *Rotate
Name Value* (Text String) and *Rotate Name Type* (Enumeration). The standard
does not tie it to the *Unique Identifier*, and it lets a server have rules:
"The key management system MAY specify rules by which the client creates valid
rotate names. Clients are informed of such rules by a mechanism that is not
specified by this standard."

**Verdict.** Two things:

- *The Text String:* **Eviden KMS**. A compliant KMIP 2.1 client could not set
  the attribute. Fixed in 5.31.0: *Add Attribute* and *Locate* with the structure
  pass, once the value is the *Unique Identifier* (seen on 2026-12-27).
- *The value equal to the Unique Identifier:* **Ambiguous**, a rule the
  standard permits. With it the attribute can only be set with *Add
  Attribute*, since at *Create* the identifier is not known. The suite follows
  the rule the flexible way.

#### D9. KMIP 2.1 attributes in KMIP 2.0 responses

**What happens.** In a KMIP 2.0 exchange, *Export* and *Get Attributes* (all)
return attributes that only exist from 2.1 (*Rotate Generation* among them).

**Reproduction.** The tolerant twin checks of D6 in the KMIP 2.0
configurations: they pass only because the suite drops attributes that the
message's version does not define (`tolerable` in `verifications/runners/rust/src/kit.rs`).

**Standard.** Spec 2.0 §4 does not define *Rotate Generation*; it appears in
Spec 2.1 §4.50.

**Verdict: Eviden KMS.** Hidden behind D6 today: once D6 is tolerated, a strict
reader meets this one.

**Update, 2026-12-30: fixed.** Measured on 5.31.0 with a key that was rotated. In KMIP 2.1
it has *Rotate Date*, *Rotate Generation*, *Rotate Interval* and *Rotate Latest*. In 2.0 none
of them is in *Get Attribute List*, *Get Attributes* or *Export*. The fix is
[PR #1701](https://github.com/Cosmian/kms/pull/1701). The library still reads such an answer
with `UnreadableAttributes::Keep`, for 5.30.0 and for other servers.

---

### Behaviour

#### D10. *Sign* with PKCS#1 v1.5 padding returns RSASSA-PSS

*Whose:* the server. *Rows:* 11 RSA PKCS#1 v1.5, SHA-1; 11 RSA PKCS#1 v1.5, SHA-256; 11 RSA PKCS#1 v1.5, SHA-384; 11 RSA PKCS#1 v1.5, SHA-512.

**What happens.** *Sign* with an RSA key and Cryptographic Parameters
{*Padding Method* PKCS1 v1.5, *Hashing Algorithm* SHA-n} returns Success and a
signature that is not PKCS#1 v1.5: it verifies as RSASSA-PSS with the same
hash. Naming the scheme with *Digital Signature Algorithm* (SHA-256 with RSA
Encryption, and so on) gives a correct PKCS#1 v1.5 signature.

**Reproduction.** *Sign and Signature Verify*, rows *RSA PKCS#1 v1.5, SHA-256 /
SHA-384 / SHA-512 / SHA-1*, check *Padding Method PKCS1 v1.5 and Hashing
Algorithm*, over TTLV and over JSON the flexible way.

**Evidence.** `wrong result: OpenSSL does not accept the server's signature for
these parameters; it is a valid RSASSA-PSS with SHA-256 signature`. The suite
verifies every server signature locally with OpenSSL and, when it fails, tries
the other schemes to name what was returned.

**Standard.** Spec 2.1 §6.1.55 "Sign": the request carries the Cryptographic
Parameters for the signature. Spec 2.1 §4.16 "Cryptographic Parameters" holds
*Padding Method*, *Hashing Algorithm* and *Digital Signature Algorithm* as
fields of equal standing; Spec 2.1 §11.37 "Padding Method Enumeration" has
both *PSS* and *PKCS1 v1.5*. Nothing allows one to be substituted for the
other.

**Verdict: Eviden KMS.** It is the most serious behavioural finding: the
answer is a success and the signature is of another scheme, so a verifier
elsewhere rejects it.

#### D11. ECDSA ignores the *Hashing Algorithm*

*Whose:* the server. *Rows:* 11 ECDSA P-384, SHA-384; 11 ECDSA P-521, SHA-512.

**What happens.** *Sign* with a P-384 or P-521 key and {*Cryptographic
Algorithm* ECDSA, *Hashing Algorithm* SHA-384 or SHA-512} returns an ECDSA
signature over SHA-256. With *Digital Signature Algorithm* (ECDSA with
SHA-384...) the hash is honoured.

**Reproduction.** *Sign and Signature Verify*, rows *ECDSA P-384, SHA-384* and
*ECDSA P-521, SHA-512*, check *Cryptographic Algorithm ECDSA and Hashing
Algorithm*.

**Evidence.** `wrong result: ... it is a valid ECDSA with SHA-256 signature`.

**Standard.** As D10 (Spec 2.1 §6.1.55 and §4.16).

**Verdict: Eviden KMS.**

#### D12. *Locate* ignores attributes it does not index

*Whose:* the server. *Rows:* 1 Locate.

**What happens.** *Locate* with an attribute the server does not index returns
objects that do not have that attribute or value, instead of filtering by it or
refusing. It filters correctly by *Name*, *Object Group*, *Link*, *Application
Specific Information* and *State* (each verified by a check of its own), and
the check *by several attributes* (*Name*, *Object Type*, *Cryptographic
Algorithm*, *Cryptographic Length*) passes.

**Reproduction.** Row *Locate*, checks *by ...*. Each creates two objects
that differ in one attribute, locates by it together with the suite's object
group, and requires that only the matching one comes back.

**Evidence.** `wrong result: Locate also finds the object that does not have
the attribute` in every configuration for: *Activation Date*, *Alternative
Name*, *Comment*, *Contact Information*, *Cryptographic Parameters*,
*Cryptographic Usage Mask*, *Deactivation Date*, *Description*, *Extractable*,
*NIST Key Type*, *PKCS#12 Friendly Name*, *Process Start Date*, *Protect Stop
Date*, *Protection Level*, *Protection Period*, *Protection Storage Mask*,
*Quantum Safe*, *Rotate Automatic*, *Rotate Interval*, *Rotate Offset*,
*Sensitive*, *Usage Limits*, *Vendor Attribute*.

**Standard.** Spec 2.1 §6.1.28 "Locate" (Spec 2.0 §6.1.27): "Returned objects
SHALL match all of the attributes in the request."

**Verdict: Eviden KMS.** Cosmian's own page for *Locate* lists what it
filters by (tags, algorithm, key format, links, certificate fields), so the
limitation is documented; ignoring the rest without an error is what breaks the
standard, and it is dangerous for a caller that acts on the result (for
example, destroying "every key with *Deactivation Date* before X").

#### D13. *Certify* does not read the standard certificate attributes

**What happens.** *Certify* with the subject given as the KMIP attributes
*Certificate Subject CN*, *O*, *C* is refused. The server wants the subject in
a structure with a vendor extension tag (0x540001, "CertificateAttributes"), a
shape taken from KMIP 1.x.

**Reproduction.** Row *Certify*, check *a public key, subject as KMIP
attributes* (refused) against *subject in Cosmian's Certificate Attributes
structure* (pass over TTLV).

**Evidence.**

```
ERROR kmip_binary: crate/server/src/core/operations/message.rs:649: fn_name="process_message" Operation processing failed: Invalid Request: Certify from Subject: the subject name is not found in the attributes user="kmipkit"
```

**Standard.** Spec 2.1 §4.6 "Certificate Attributes", Table 39 (Spec 2.0 §4.6):
the certificate fields are individual attributes (*Certificate Subject CN*,
*Certificate Subject O*...). Spec 2.1 §6.1.6 "Certify" takes "Attributes".

**Verdict: Eviden KMS.** The suite sends the vendor structure as an
attribute (`cosmian_subject` in `verifications/runners/rust/src/checks/operations.rs`).

**What the library does.** It sends the standard attributes, as KMIP says,
and has the structure as a vendor type, named by type in the request
([decision 0012](../decisions/0012-vendor-extensions.md)):
`kmipkit::vendors::cosmian::CertificateAttributes`, given as any attribute
(`.attribute(subject)`; `kmip_item_cosmian_certificate_attributes` in C,
and the same class in each binding). The profile of Eviden KMS does not
translate the standard attributes into it: a profile says how values are
written, not which attributes a request has. When the server refuses the
subject, the error's hint names the structure, and the profile if the
connection has none (since 2026-12-10).

#### D14. Certificate attributes the server must set are missing

*Whose:* the server. *Rows:* 16 Certificate Attributes; 16 Digital Signature Algorithm; 16 X.509 Certificate Identifier; 16 X.509 Certificate Issuer; 16 X.509 Certificate Subject.

**What happens.** For a certificate registered by the client, and for one made
by *Certify*, *Get Attributes* does not return *X.509 Certificate Identifier*,
*X.509 Certificate Issuer*, *X.509 Certificate Subject*, *Digital Signature
Algorithm*, nor *Certificate Subject CN* / *Certificate Issuer CN*.
*Certificate Type*, *Certificate Length* and *Link* are returned.

**Reproduction.** Attributes, rows *X.509 Certificate Identifier / Issuer /
Subject*, *Digital Signature Algorithm*, *Certificate Attributes*, checks *set
by the server: ...*.

**Evidence.** `wrong result: Get Attributes does not return the attribute`.

**Standard.** Spec 2.1 §4.61, §4.62, §4.63 (Spec 2.0 §4.54 to §4.56): each
"SHALL be set by the server" from the certificate. Spec 2.1 §4.22 "Digital
Signature Algorithm" (same number in 2.0): set by the server for certificates.

**Verdict: Eviden KMS**, and **Eviden KMS README**, whose attribute table marks
them as supported.

#### D15. *Lease Time*, *Opaque Data Type*, *Key Value Present*, *Key Value Location*

*Whose:* the server. *Rows:* 16 Opaque Data Type.

**What happens.** *Get Attributes* never returns *Lease Time* or *Opaque
Data Type*. *Key Value Present* and *Key Value Location* it returns where
KMIP has them, on a key registered without its Key Value: until 2026-12-12
the check read them after *Create*, where KMIP does not require them, and
they counted here as not returned.

**Reproduction.** Attributes, the four rows, checks *set by the server: ...*.

**Standard and verdict.**

| Attribute | Standard | Verdict |
|---|---|---|
| *Lease Time* | Spec 2.1 §4.30 (2.0 §4.30): "A server SHALL store in this attribute the maximum Lease Time it is able to serve"; its rules table (Table 89; 2.0, Table 87) has "SHALL always have a value: No". The server gives no leases (*Obtain Lease* is not supported), so it has none to store. An earlier version of this document, and the issue filed with it, quoted the table wrongly. | **Eviden KMS README** (marked supported) |
| *Opaque Data Type* | Spec 2.1 §4.37 (2.0 §4.37): it is the type given at *Register* and SHALL be set by the server. The value registered is returned inside the object by *Get*, not as an attribute. | **Eviden KMS** |
| *Key Value Present* | Spec 2.1 §4.28: "SHALL be created by the server if the Key Value is absent from the Key Block in a Register request." Not required on a key the server generated. | **None**: on a key registered without its Key Value it is false, as it should be. |
| *Key Value Location* | Spec 2.1 §4.27: "MAY be specified by the client when the Key Value is omitted from the Key Block in a Register request." Not expected on a key the server generated. | **None**: given at *Register* of a key without its Key Value, it is returned as sent. |

#### D16. *Asynchronous Indicator* Mandatory is answered synchronously

**What happens.** A *Create* with *Asynchronous Indicator* Mandatory is
performed at once and answered with Success and no *Asynchronous Correlation
Value*. Prohibited and Optional are answered synchronously, which is correct.

**Reproduction.** Messages, rows *Asynchronous Indicator: Prohibited /
Optional / Mandatory*, check *on a Create*.

**Evidence.** `wrong result: the server performed the request synchronously,
with no Asynchronous Correlation Value` in the eight configurations. *Poll*,
*Cancel* and *Query Asynchronous Requests* answer *Operation Not Supported*.

**Standard.** Spec 2.1 §9.2 and §11.3 "Asynchronous Indicator Enumeration",
Table 431: Mandatory, "The server SHALL process all batch items in the request
asynchronously"; Optional, "The server MAY process each batch item in the
request either asynchronously ... or synchronously"; Prohibited, "The server
SHALL NOT process any batch item asynchronously." Spec 2.0 §9.2 and §11.3 are
equivalent.

**Verdict: Eviden KMS.** A server without asynchronous operations should
refuse Mandatory. The practical harm is small: the object is created and the
library returns it (it does not insist on *Operation Pending*).

**Update, 2026-12-27: fixed.** 5.31.0 refuses it: `Feature Not Supported:
Asynchronous processing is not supported by this server`.

#### D17. *Get* of a Deactivated key is denied

**What happens.** *Get* on a Deactivated symmetric key answers `Permission
Denied: DENIED`. *Export* of the same key works, and so does *Get* of a
Compromised key.

**Reproduction.** Row *Get*, checks *a Deactivated key* and *a Compromised
key*.

**Standard.** Spec 2.1 §6.1.19 "Get" sets no condition on the state. Spec 2.1
§4.57 "State" restricts cryptographic use of a Deactivated object ("SHALL NOT
be used for applying cryptographic protection"), not retrieval. Neither
forbids a server policy.

**Verdict: Ambiguous.** Cosmian documents it in its page for *Get* ("use
*Export*"). The *Result Reason* is unhelpful, and allowing Compromised while
denying Deactivated is odd, but it is policy, not protocol.

**What the library does.** Nothing changes in what it sends. The hint of
*Permission Denied* names both causes, the client's identity and the
object's state, with *Export* for a Deactivated key (since 2026-12-10;
before, it named only the identity). The guide of every language says it
where it shows *Re-key*, which leaves the old key Deactivated
([the life of a key](../rust/keys.md#the-life-of-a-key)).

#### D18. Split keys

**What happens.** *Create Split Key* and *Join Split Key* work with the XOR
method only; the three polynomial methods answer *Feature Not Supported* ("not
yet implemented"). The parts are created Sensitive and *Get* refuses them
(`Sensitive: DENIED`), so they cannot be handed to their holders with *Get*.
*Register* of a Split Key answers "Register is not yet supported for objects of
type: SplitKey".

**Reproduction.** Rows *Create Split Key*, *Join Split Key*; Managed objects,
row *Split Key*.

**Verdict: Eviden KMS README.** The operations and the object are marked as
supported with no caveat. The refusals themselves are clean.

#### D19. *Set Constraints*

*Whose:* the server's design. *Rows:* 1 Set Constraints; 18 Set Constraints: a Create outside them is refused.

**What happens.** KMIP 2.1 *Set Constraints* answers `Permission Denied:
SetConstraints requires a configured Crypto Officer`. *Get Constraints* works
(row *Get Constraints*, check *with no constraints set*, passes); reading back
a constraint could not be tried. *PKCS#11* is refused like *Set Constraints*.

**Evidence.**

```
ERROR kmip_binary: crate/server/src/core/operations/message.rs:649: fn_name="process_message" Operation processing failed: Access denied: SetConstraints requires a configured Crypto Officer user="kmipkit"
```

**Verdict: Eviden KMS README.** The documentation says that when no role is
configured any authenticated user may perform these operations; this server
has no roles in `kms.toml`. For *PKCS#11* the documentation does state the
requirement (an HSM and a Crypto Officer), so that refusal is consistent. Not
tested with a Crypto Officer: it needs a change of server configuration, which
was out of bounds.

#### D20. "RSA-OAEP with AES-128-GCM" through *Encrypt*

*Whose:* the server. *Rows:* 19 RSA-OAEP with AES-128-GCM (hybrid).

**What happens.** `algorithms.md` lists a hybrid scheme, RSA-OAEP with
AES-128-GCM, for *Encrypt*, selected with an RSA key and *Cryptographic
Algorithm* AES. The request answers `General Failure: Unexpected server error:
Unable to encrypt with RSA: algorithm not supported for encrypting: AES`. The
equivalent scheme does work for key wrapping (row *RSA-AES Key Wrap*).

**Verdict: Eviden KMS README.** A *General Failure* for an unsupported
combination is also poor: Spec 2.1 §11.46 "Result Reason Enumeration" has
*Unsupported Cryptographic Parameters* for it.

#### D21. EC key pair with a length and no curve

*Whose:* neither. *Rows:* 9 EC P-256.

**What happens.** *Create Key Pair* with *Cryptographic Algorithm* EC,
*Cryptographic Length* 256 and no *Recommended Curve* returns an X25519 key
(the public key is OpenSSL NID 1034), not P-256.

**Reproduction.** Key pairs, row *EC P-256*, check *EC, the curve implied by
the length*.

**Standard.** Spec 2.1 §4.14 "Cryptographic Domain Parameters" makes the curve
optional and gives no default; the curves are in §11.45 "Recommended Curve
Enumeration".

**Verdict: Ambiguous.** X25519 is a surprising default for the algorithm value
"EC". Always send *Recommended Curve*.

#### D22. Post-quantum algorithms

**What happens.** ML-KEM, ML-DSA and SLH-DSA work in KMIP 2.0 and 2.1 messages
when the *Cryptographic Algorithm* carries the value KMIP 3.0 gives them. KMIP
2.x does not define those values, so the library refuses to write them by name
in a 2.x message (`Cryptographic Algorithm ML-KEM-768 does not exist in KMIP
2.1`); the suite sends the bare number, which the library allows.

**Reproduction.** Key pairs, rows *ML-KEM-768*, *ML-DSA-65*,
*SLH-DSA-SHA2-128s*; *Sign*, row *ML-DSA-65*; checks *by name* and *by the KMIP
3.0 value, in this version's message*.

**Standard.** Spec 2.1 §11.12 "Cryptographic Algorithm Enumeration" does not
have these values; they are in Spec 3.0.

**Verdict: Eviden KMS**, as an extension rather than a defect: the server
offers 3.0 values without offering KMIP 3.0. The library is right to refuse
the name and right to let a caller send a number.

#### D23. *NIST Key Type* and *Rotate Automatic* after creation

**What happens.** Both can be set at *Create*; *Add Attribute* on an existing
object answers `Read Only Attribute: DENIED: this attribute is server-managed
and cannot be added by the user`.

**Standard.** The rules tables of both (Spec 2.1, Table 98 and Table 126) have
"Modifiable by client: No"; that of *Rotate Automatic* has "Initially set by:
Client or Server". Spec 2.1 §4: "The server policy MAY further restrict these
attribute characteristics." *Add Attribute*: "Read-Only attributes SHALL NOT
be added using the Add Attribute operation." A server that sets the attribute
itself when the object is created may so count a later *Add Attribute* as a
change.

**Verdict: Ambiguous**, a restriction the standard permits; the *Result
Reason* is the right one. The suite no longer tries it.

#### D24. Smaller differences with the documentation

All **Eviden KMS README**; none breaks the protocol.

| What | Measured | Documentation |
|---|---|---|
| ChaCha20 (no Poly1305) | Only an 8-byte nonce is accepted (`expected 8 bytes for Chacha20, got 12`); the RFC 8439 form has 12. | Listed with no remark. |
| 3DES | *Create* accepts lengths 112 and 168 only (not 192); *Encrypt* with 3DES is refused. 168 is the length of the test cases of the standard (SKFF-M-4-21 and the others of the kind), and what the suite now asks for; Spec 2.1 only says "typically from 112 to 192 bits". | 3DES key creation listed. |
| Public key in format X.509 | *Register* works; in 5.30.0 *Get* asking for X.509 answered *Key Format Type Not Supported*. Fixed in 5.31.0. | Format marked supported for public keys. |
| Certificate Request | *Register* answers "not yet supported". | Object marked supported (it is, as an input of *Certify*). |
| *Signature Verify* with a Certificate's identifier | `Invalid Object Type`. | Not mentioned. |
| *Ping*, *Log* | Both work (KMIP 2.1) and *Query* lists them. | Missing from the operations table. |
| *Wrapping Method* MAC/sign | `General Failure ... wrapping key uid is missing`. | Not mentioned; a clean refusal would be better. |
| Transparent DSA public key | *Register* is accepted, and in 5.30.0 *Get* then answered *General Failure*. 5.31.0 gives it. | DSA marked unsupported; the *Register* should be refused. |
| AES-CBC without *Padding Method* | The server pads with PKCS5. | Stated in its sources; Spec 2.1 §4.16 gives no default. |
| *Interop* | `Operation Not Supported: Interop is disabled`. | Not mentioned in the operations table. |
| *Import* of a PKCS#12 archive | Besides the private key and the certificate, the server makes a public key named `<identifier>_pk`. In 5.30.0 no *Link* of the private key pointed to it (the only link was *PKCS#12 Certificate Link*), so a client that followed links to clean up left it behind. Since 5.31.0 the private key also has a *Public Key Link* to it (measured on 2026-12-30). | Not mentioned. |
| *Derive Key*, method *Asymmetric Key* | Works: two X25519 pairs agree on a secret from both sides (checked through keys derived from it, since the secret itself is not extractable). | Not mentioned. |

---

#### D25. Operations the server does not offer

*Whose:* the server's design. *Rows:* 1 Process; 1 Query Asynchronous Requests; 1 Set Defaults.

In KMIP 2.1 these three operations answer Operation Not Supported, cleanly, in every transport. Process (Spec 2.1 section 6.1.39) and Query Asynchronous Requests (6.1.41) only make sense with asynchronous operations, which the server does not have (see D16). Set Defaults (6.1.53) is not offered either. Operation Not Supported is a Result Reason that the error tables of the spec allow for any operation. None of the three is listed in the documentation: its tables of operations do not have them. In KMIP 2.0 the rows are N/A, since the operations do not exist there. The rows were not filtered out automatically only because Process and Query Asynchronous Requests also have a check that hit D16.

#### D26. Query returns no Profile, Validation or Capability Information

*Whose:* neither. *Rows:* 5 Profile Information; 5 Validation Information; 5 Capability Information.

The check sends Query with Query Profiles, Query Validations or Query Capabilities and counts the base object as supported only if the answer carries at least one of it (`verifications/runners/rust/src/checks/operations.rs`, the loop over `others`). The server answers Success with none. Spec 2.1 section 6.1.40 (2.0 section 6.1.37) says that for Query Validations "zero or more Validation Information fields SHALL be returned" and "a server MAY elect to return no validation information". Profile Information "SHALL be returned ... if the server supports any Profiles", and the text sets no rule for Capability Information. Cosmian's README marks the three as not supported, so an empty answer is allowed and matches the documentation; the row only records that the server does not offer them.

#### D27. *Data* naming an earlier output is encrypted as bytes

*Whose:* the server. *Rows:* 18 Batch: Decrypt with Ephemeral, then Encrypt of its output.

**What happens.** One message: *Decrypt* with one key, marked *Ephemeral*,
then *Encrypt* with another key whose *Data* is the enumeration *Data*
value *Decrypt* (1): "the output of the Decrypt". The server honours
*Ephemeral* (the *Decrypt* answer has no *Data*), but the *Encrypt* does not
take the output of the *Decrypt*: it encrypts one byte, `01`, the value of
the enumeration. Decrypting the new ciphertext gives `01`, not the 22 bytes
of the plaintext. Nothing says that it went wrong: a program that trusted
the answer would store the ciphertext of one byte and could retire the old
key.

**Reproduction.** Table 18, row *Batch: Decrypt with Ephemeral, then
Encrypt of its output*, every configuration; the row *Policy: data encrypted again
inside the server* of the suite `agility`; or the `reencrypt` example of any language
against this server.

**Standard.** Spec 2.1 §7.9 "Data", Table 360: *Data* is a Byte String
("The Data"), an Enumeration (the *Data* enumeration, Table 444) or an
Integer ("Zero based nth Data in the response"). The same in 2.0. An
enumeration is not data to encrypt; a server that does not keep outputs
should refuse it (for example with *Invalid Field*), not read it as bytes.

**Verdict: Eviden KMS.** Re-encrypting in one message, without the
plaintext reaching the client, does not work against this server
(`Guard::reencrypt` of `kmipkit-agility` sees it and fails, and does it
through the client when it is told to); the guides of the library say to decrypt the result once before relying on it
([Rust](../rust/batches.md#keeping-an-output-on-the-server-ephemeral)).

#### D28. *Rotate Automatic* does nothing by default

*Whose:* the server's configuration. *Rows:* 18 Rotate Automatic: a short interval rotates the key.

**What happens.** A key created with *Rotate Automatic* true and *Rotate
Interval* 3 (seconds), then activated, has no replacement four seconds
later: no *Replacement Object* link, and no *Rotate Generation*. The server
accepts both attributes and returns *Rotate Automatic* (row 16), and
*Rotate Interval* only as a Long Integer (D7); but, as `cosmian_kms --help`
says, its rotation runs in a background task that is off unless
`--auto-rotation-check-interval-secs` is set, and then checks at most once
a minute ("must be at least 60 seconds"). The container of the
verification does not set it.

**Reproduction.** Table 18, row *Rotate Automatic: a short interval
rotates the key*, KMIP 2.1.

**Standard.** Spec 2.1 §4.48 "Rotate Automatic": "If set to True, specifies
the Managed Object will be automatically rotated by the server using the
Rotate Interval"; §4.51 "Rotate Interval": rotation "is performed by the
server when the difference between the Initial Date of the Managed Object
and the current server time reaches or exceeds this value". The standard
says neither how promptly nor that a server may turn it off.

**Verdict: Eviden KMS (configuration).** As shipped, *Rotate Automatic*
is stored and not acted on, which a client cannot see; with the task on,
according to its help, a key would rotate within a minute of its interval
(not measured). A policy that relies on
the server rotating keys has to check this setting of the server.

#### D29. *Register* leaves no *Last Change Date*

*Whose:* the server. *Rows:* 18 Opaque Object: Last Change Date follows a change.

**What happens.** An *Opaque Object* just registered has no *Last Change
Date*: *Get Attributes* asking for it returns none. After *Add Attribute*
(a *Name*) it has one. Keys made with *Create* have it from the start (row
16 *Last Change Date*).

**Reproduction.** Table 18, row *Opaque Object: Last Change Date
follows a change*, every configuration.

**Standard.** Spec 2.1 §4.29 "Last Change Date", Table 87: "SHALL always
have a value", initially set by the server, implicitly set by *Register*
among others. The same in 2.0.

**Verdict: Eviden KMS.** A client that looks for objects changed since a
date (to see which policy objects to fetch again, for instance) misses
those registered and not changed since.

#### D30. Two *Application Specific Information* in one request are refused

*Whose:* the server. *Rows:* 18 Application Specific Information: two instances in one Create.

**What happens.** A *Create* whose attributes have two *Application
Specific Information*, of two namespaces, is refused: *Invalid Message*,
"Failed to parse RequestMessage: duplicate field
`ApplicationSpecificInformation`". One instance is kept, read back and
searched by, in *Create*, *Create Key Pair* (on both keys), *Register* and
*Re-key* (rows 18 *Application Specific Information: ...*).

**Reproduction.** Table 18, row *Application Specific Information:
two instances in one Create*, every configuration.

**Standard.** Spec 2.1 §4.4 and 3.0 Table 57: *Application Specific
Information* allows multiple instances. The same in 2.0.

**Verdict: Eviden KMS.** A program that writes its own *Application
Specific Information* cannot have the guard of `kmipkit-agility` add its
mark in the same request on this server: there, the mark goes in a *Vendor
Attribute* or the *Description* (`PolicyTag`).

#### D31. Over HTTPS, the connection is closed after a *Validate* that answers Invalid

**What happens.** *Validate* of a certificate with its signature altered is
answered Success with *Validity Indicator* Invalid, over HTTP 200 and with
the connection to be kept; the server then closes it. The next request on it
finds it closed. Over TTLV/TLS the connection stays open. Why is not known.

**Reproduction.** Verified in 2.0 and 2.1 over TTLV/HTTPS, with
`--only Validate` and `KMIPKIT_LOG=trace`, before the verification opened
another connection after that answer. No row shows it now.

**Standard.** KMIP does not say. HTTP/1.1 lets a server close a connection
that is idle (RFC 9112 §9).

**Verdict: Ambiguous.** The library sends again only what is safe to repeat,
so a *Create Key Pair* right after such an answer fails with a connection
error, and the program has to decide.

#### D32. *Re-certify* deactivates the old certificate

**What happens.** After a *Re-certify* the old certificate is *Deactivated*,
and its *Deactivation Date* is the time of the operation. The new one is right:
the same subject and key, another serial number, linked to the old one.

**Reproduction.** The row *Certificates: one issued again* of the suite `agility`,
every configuration: the renewal ends with the problem `ReplacedNotActive`.

**Standard.** Spec 2.1 §6.1.45 says what the new object has and what the old
one gets, a link to the new one, and nothing of its state. §4.57 has the ways
from *Active* to *Deactivated*: *Revoke*, the *Deactivation Date* arriving, and
its change by a client. A server may also change that date (§4.18).

**Verdict: Ambiguous.** The library says it as a problem of the renewal, since
who uses the certificate through the KMS has to change at once. It is the
behaviour of its *Re-key* too. Cosmian says that it is deliberate
([Cosmian/kms#1676](https://github.com/Cosmian/kms/issues/1676)).

#### D33. The *Digest* of some keys is not of their *Key Material*

*Whose:* the server. *Rows:* 16 Digest: of the Key Material.

**What happens.** The *Digest* (SHA-256) of an AES key given to *Register* is
that of its bytes. That of an AES key made by *Create*, of both keys of an RSA
pair and of the public key of an EC pair made by *Create Key Pair*, is not the
SHA-256 of the *Key Material* as the server gives it, nor of its other formats;
two copies of one key have then two *Digests*. A key that was registered
wrapped, and is kept so, has another too. Those of an EC private key and of an
Ed25519 pair it made are right.

**Reproduction.** *Create* of AES-256, *Get* in *Raw*, SHA-256 of it, and *Get
Attributes* (2026-12-23, KMIP 2.1, TTLV over TLS). Since 1.5.0 the row "Digest: of the Key
Material" of the verification compares them: on 5.31.0 (2026-12-27) it says the same.

**Standard.** Spec 2.1 §4.21 and 3.0 §4.24: the digest is calculated on the
*Key Material*, on its bytes if it is a Byte String and on its TTLV if it is a
structure.

**Verdict: Eviden KMS.** It is seen when keys are [moved to another
server](../transfer.md): the *Digest* cannot say that it is the same key, and
its use can (`--check-use`). Cosmian has confirmed it
([Cosmian/kms#1865](https://github.com/Cosmian/kms/issues/1865)). A key made
before the correction keeps the *Digest* it has, so `--check-use` is still
needed for it in a corrected version.

#### D34. An EC key that is registered is said to be of ECDH

**What happens.** The *Cryptographic Algorithm* of a P-256 key given to
*Register* as EC, or as ECDSA, is ECDH, the private key and the public one. So
is that of a pair that *Import* takes. That of a pair made by *Create Key Pair* is
the one asked for, EC or ECDSA.

**Reproduction.** *Register* of a private key of P-256 in PKCS#8, with
*Cryptographic Algorithm* EC in the *Key Block* and *Cryptographic Usage Mask*
Sign, and *Get Attributes* (*Cryptographic Algorithm*). Seen on 5.30.0 on
2026-12-23 when keys were moved to it, and on 5.31.0 on 2026-12-27 with
*Register* (KMIP 2.1, TTLV over TLS) and with the row "Transfer: a key, a pair and
a secret to another server" of the suite `transfer` (KMIP 2.0, 2.1 and 3.0 in the source).

**Standard.** Spec 2.1 §4.13: it is the algorithm of the object, set when the object
is created or registered. ECDH and ECDSA are values of their own, apart from EC, and a key
that is registered to sign is not one of ECDH.

**Verdict: Eviden KMS.** The key works: it signs, and what it signs is verified. It is
seen when keys are [moved to it](../transfer.md): the pair is there and is told as
`differs`. A policy or an inventory that asks for the algorithm also reads ECDH.
Tracked in [#1934](https://github.com/Cosmian/kms/issues/1934).

#### D35. Tags of a certificate in another case

**What happens.** In JSON, the answer to *Get Attributes* of a certificate has tags whose
names are not the normalized ones:

| Written | Normalized |
|---|---|
| `CertificateSubjectCn`, `CertificateIssuerCn` | `CertificateSubjectCN`, `CertificateIssuerCN` |
| `CertificateSubjectOu`, `CertificateIssuerOu` | `CertificateSubjectOU`, `CertificateIssuerOU` |
| `CertificateSubjectSt`, `CertificateIssuerSt` | `CertificateSubjectST`, `CertificateIssuerST` |
| `CertificateSubjectUid`, `CertificateIssuerUid` | `CertificateSubjectUID`, `CertificateIssuerUID` |
| `CertificateSubjectDc`, `CertificateIssuerDc` | `CertificateSubjectDC`, `CertificateIssuerDC` |
| `CertificateSubjectDnQualifier`, `CertificateIssuerDnQualifier` | `CertificateSubjectDNQualifier`, `CertificateIssuerDNQualifier` |
| `PKCS12FriendlyName` | `PKCS_12FriendlyName` (D4 is the same name in a request) |

The others of the subject and the issuer (`O`, `C`, `L`, `Email`, `SerialNumber`, `Title`)
are right. They are inside `CertificateAttributes`, the server's own structure (D5), which a
client reads by name only if it has the server's profile or its vendor tables.

It is so only in its answers: in a request it reads `CertificateSubjectCN` as an
*Attribute Reference*, and refuses `CertificateSubjectCn` (`data did not match any variant of
untagged enum AttributeReference`). That reference is answered with no attribute, although
the certificate has the name.

**Reproduction.** *Get Attributes*, with only the *Unique Identifier* of a certificate, over
`JSON/HTTPS` with KMIP 2.1. Seen on 5.31.0 on 2026-12-27.

**Standard.** Profiles 2.1 §5.5.1.1 (§5.4.1.1 for XML), Normalizing Names: only the first
letter of each word is changed, to a capital, so that "Certificate Subject CN" gives
`CertificateSubjectCN`.

**Verdict: Eviden KMS.** KMIPKit 1.4.0 and earlier refused the whole answer (`unknown tag
"CertificateSubjectCn"`), so that no attribute of a certificate could be read in JSON, and a
[transfer](../transfer.md) that looked for its marks in the target stopped at it. From 1.5.0
on, `TextReading::Lenient`, the default, reads the name of a tag in any case and with or
without underscores. `Strict` refuses it, as before.

#### D36. A key wrapped with AES-GCM has its IV inside

*Whose:* the server. *Rows:* 15 AES-GCM.

**What happens.** *Get* and *Export* with a *Key Wrapping Specification* of *Block Cipher
Mode* GCM give the IV, the ciphertext and the tag as the wrapped key, and a *Key Wrapping
Data* without *IV/Counter/Nonce*. In *Register* and *Import* the same is expected: a wrapped
key whose IV is in *Key Wrapping Data* is registered, and *Get* of it unwrapped (or the
*Import*) fails with *Cryptographic Failure*.

**Reproduction.** The four variants of the row "AES-GCM" of key wrapping, in the suite
`kmip`; the same with the IV inside pass, in the suite `vendor`. Seen on 5.31.0 on
2026-12-27, KMIP 2.1, TTLV over TLS. Until then the verification took any of the two, and the
row passed.

**Standard.** Spec 2.1 §3.3, *Key Wrapping Data*: *IV/Counter/Nonce*, "if required by the
wrapping method". GCM requires one, and another client looks for it there.

**Verdict: Eviden KMS.** A key it wraps this way is opened only by who knows where the IV is.
AES Key Wrap with Padding, which has no IV, has no such difference. Tracked in
[#1935](https://github.com/Cosmian/kms/issues/1935).

#### D37. Protection Storage Masks is not read

*Whose:* the server. *Rows:* 16 Protection Storage Mask.

**What happens.** *Create* with *Protection Storage Masks*, the field in which the client says
which masks it takes, is refused with *Invalid Message*: `Failed to parse RequestMessage: invalid
type: map, expected struct ProtectionStorageMasks` over TTLV, and the same without its first words
over JSON. The check that looks for a key by that mask with *Locate* stops at this *Create* too.

**Reproduction.** *Create* of an AES-256 key with *Protection Storage Masks*: *Protection Storage
Mask* Software, *Protection Storage Mask* Hardware. Seen on 5.31.0 on 2026-12-30, in KMIP 2.0 and
2.1, over TTLV on TLS and TTLV and JSON over HTTPS. The attribute *Protection Storage Mask* in *Create*,
which is not the client's to set, is taken.

**Standard.** Spec 2.1 §7.33: *Protection Storage Masks* is a structure "that contains an ordered
collection of Protection Storage Mask selections acceptable to the client". The attribute *Protection
Storage Mask* is initially set by the server (§4.44).

**Verdict: Eviden KMS.** No setting of the library changes it: a program leaves the field out.

### Known before this work

Listed for completeness; not new. They are in `docs/interop.md` and the library
already handles them.

| # | Deviation | Verdict | Handling |
|---|---|---|---|
| K1 | A KMIP 3.0 request is answered with a message whose header says 3.0 and whose layout is 2.x. | **Eviden KMS** | `Client::negotiate` falls back (`client/mod.rs`). |
| K2 | JSON: masks written as names are rejected; numbers are required. | **Eviden KMS** | `MaskNames::Number`, in the server's profile (`profiles/cosmian-kms/profile.yaml`); until 2026-12-09 the JSON encoder always wrote masks as numbers. Since then the verification's standard way writes names, and over JSON every check that sends a mask fails that way, by design. |
| K3 | JSON responses: enumeration names that differ from the normalized ones in underscores (`Invalid_Message`, `SHA256`). | **Eviden KMS** | The decoders accept them (`spec/mod.rs`), and from 1.5.0 on tags too (D35). D1 is the same defect in the other direction, which the library does not handle. |

### Consistent with the documentation

- *Operation Not Supported*, cleanly, in every configuration where the
  operation exists: *Adjust Attribute*, *Archive*, *Cancel*, *Delegated Login*,
  *Get Usage Allocation*, *Notify*, *Obtain Lease*, *Poll*, *Put*,
  *Re-Provision*, *Recover*, *Set Endpoint Role*. *Process*, *Query Asynchronous
  Requests* and *Set Defaults* answer the same, but are not listed in the
  documentation (D25).
- *Query* for Profiles, Validations and Capabilities returns nothing (marked
  unsupported).
- Refused, and either documented as missing or not mentioned: AES-CTR, CFB,
  OFB, CCM; Camellia, ARIA, SM4, Twofish;
  DSA and DH key pairs; brainpool curves; MD5, SHA-1 (for *Hash*), SHA-512/224,
  SHA-512/256, RIPEMD-160; derivation methods ENCRYPT, NIST 800-108 and AWS
  Signature Version 4 (with its three *Derivation Data*, the date, the region and the
  service of Spec 2.1 §7.12, it is refused before that, as `duplicate field
  DerivationData`); transparent DH keys; compressed EC points; Opaque format
  for symmetric keys.
- Batches: several operations in a message, *ID Placeholder* (over TTLV), and
  *Batch Error Continuation Option* Stop, Continue and Undo all behave as Spec
  2.1 §9.6 and §11.5 describe (with Undo, the *Create* before the failure is
  answered *Operation Undone* and the key is gone).

### Library findings

No behaviour of the library was found to contradict the standard. Recorded for
the maintainers:

1. **`docs/interop.md`, table "Cosmian KMS 5.30.0", row on enumeration names.**
   The sentence "The encoders write the normalized name, which the server
   accepts" is false for every name with an underscore (D1). It was true for
   the four operations tested at the time. (Existing document: not edited by
   this work.)
2. **Class of the error for an unreadable JSON response** (D3): it surfaces as
   `Error::Transport(transport::Error::Encoding)` from the HTTPS transport
   (`crates/kmipkit/src/transport/`), the same variant as a broken connection,
   whereas the same content over TTLV would be a protocol error. Its kind is
   `ErrorKind::InvalidResponse`, as for TTLV, and that is what the C ABI and
   the bindings give. Resolved: `Error::DecodeText` (D3).
3. **Usability, not a defect.** Big Integer fields of transparent keys are
   two's complement, as the header of `crates/kmipkit/src/protocol/objects.rs`
   documents; passing OpenSSL's unsigned bytes for a modulus with the top bit
   set produces a negative number, and the server answers "key is
   mathematically invalid". A constructor from an unsigned magnitude would
   avoid the trap.
4. **One refused response loses everything** (D6, D7): a single attribute of
   the wrong type makes `export` and `get_attributes` fail without access to
   the rest. Strict by design; the options are in the changes document.

### Not tested

| What | Why |
|---|---|
| KMIP 3.0 | The server does not offer it (K1). |
| XML | The server does not accept it (HTTP 422). |
| *Set Constraints* with a Crypto Officer; *PKCS#11* with an HSM; *Interop* enabled | Need a different server configuration. |
| FIPS build of the server | Only the non-FIPS image is installed; algorithm availability differs there. |
| Covercrypt, and Cosmian's non-KMIP REST endpoints | Not KMIP. |
| The vendor structure of *Certify* written by name in JSON (D5) | Not by this suite. Tested on 2026-12-08 by `tests/interop.rs`, once the library had names for vendor tags: see the update in D5. |
| Authentication other than the client certificate (a *Login* ticket and a Username/Password credential in the header were sent, always with the certificate, which is enough on its own) | Not configured on this server. |

## What to change, and where

A decision document. For each point where Eviden KMS 5.30.0 departs from the
KMIP standard and KMIPKit is affected, it gives the change the library would
need, the alternative of reporting it to Cosmian, and a recommendation. The
facts and the citations of the standard are in
[the differences](#the-differences)
(same numbers: D1, D2...); the measurements are in
[the tables](#summary).

Each entry can be read alone. The document was written on 2026-12-07 before any
change; what was decided and done since is in [Status](#status).

### Status

Decided on 2026-12-08: **the default behaviour of the library is always what
KMIP says; what a server needs beyond that is an option.** So the two library
changes recommended below were made as options that are off by default, not
as changes of the default:

| Recommendation | Done as | Closes, when turned on |
|---|---|---|
| D1 option A: enumerations as hexadecimal strings | `ClientBuilder::enumeration_names(EnumerationNames::Hexadecimal)`, in JSON and XML. Default: `ByName`. `INTEROP` block in `crates/kmipkit/src/codec/mod.rs`, `enumeration_text`. | D1, D2 |
| D6 option A: keep unreadable attributes | `ClientBuilder::unreadable_attributes(UnreadableAttributes::Keep)`; the attributes are in the response's `unread_attributes` field. Default: `Fail`. `INTEROP` block in `crates/kmipkit/src/client/mod.rs`, `result`. | D6, D7, and D9 in 5.30.0 (the response is read; those attributes are not) |
| D5, D13: Cosmian's own structure | `kmipkit::vendors::cosmian` and `ExtensionNames::ByName` (see `docs/vendors.md`). | D5 |

On 2026-12-09 every setting this server needs, and the two accommodations
of [Already done](#already-done) that stay on by default, went into the
server's profile, `profiles::cosmian_kms("5.30.0")`
(`profiles/cosmian-kms/profile.yaml`, with the date, change, reason,
standard and test of each): a connection with the profile needs nothing
else ([profiles.md](../profiles.md)). The masks of [Already done](#already-done)
became a setting at the same time: the default writes them by name, the form
of KMIP's test cases, and `MaskNames::Number`, in the profile, writes numbers.
The `INTEROP` blocks named below now point to the profile's rows.

The suite now tries every check the standard way and, if that does not pass,
the flexible way (the options on, `MaskNames::Number` among them); the
results report marks which one passed, and when both fail it shows the
flexible way's outcome. Measured on 2026-12-08, when masks were still written
as numbers by default: over JSON, 218 (KMIP 2.0) and 224 (2.1) checks passed
the standard way and 394 and 400 counting the flexible way. On 2026-12-09,
with masks by name by default: over JSON, 32 and 34 pass the standard way,
since nearly every check sends a mask, and still 394 and 400 counting the
flexible way; over TTLV, 396 and 402, and 398 and 404, as before.

Not done: D3 options A and C. The issues were filed as
<https://github.com/Cosmian/kms/issues/1674>; what Cosmian answered is in
[the discrepancies](#what-cosmian-answered).

Conventions used in every entry:

- **Sent to compliant servers?** Whether the change alters the bytes a server
  that follows the standard receives. "No" means only reading changes, or the
  change is opt-in.
- Any change adopted for this server carries an `INTEROP` block in the code
  (date, server, change, reason, standard), as `docs/interop.md` requires.
- The draft issues below were filed together as
  <https://github.com/Cosmian/kms/issues/1674>.

### Overview

| # | Discrepancy | Recommendation | Changes what is sent? |
|---|---|---|---|
| D1 | JSON: enumeration names with an underscore rejected | **Change the library** (write enumerations as hexadecimal strings in JSON) **and report** | Yes, to an equally standard form |
| D2 | JSON: `IDPlaceholder` not understood | Solved by D1's change; **report** | Same as D1 |
| D3 | JSON: unreadable enumeration names in responses | **Report**; small library change for the error class | No |
| D4 | JSON: tag `PKCS_12FriendlyName` | **Report** only | No |
| D5 | JSON: vendor structure of *Certify* | Nothing (depends on D13) | No |
| D6 | *Short Unique Identifier* as Text String | **Change the library** (tolerant read) **and report** | No |
| D7 | Intervals as Long Integer | **Change the library** (tolerant read) **and report** | No |
| D8 | *Rotate Name* as Text String | **Report** only | No |
| D9 | 2.1 attributes in 2.0 responses (fixed in 5.31.0) | **Change the library** (tolerant read), with D6 | No |
| D10 | PKCS#1 v1.5 *Sign* returns PSS | **Report** (security-relevant); document the working form | No |
| D11 | ECDSA ignores the hash | **Report**; document the working form | No |
| D12 | *Locate* ignores attributes | **Report**; document | No |
| D13 | *Certify* needs a vendor structure | **Report**; optional vendor helper later | No |
| D14, D15 | Attributes the server does not set | **Report** only | No |
| D16 | Asynchronous Mandatory performed synchronously | **Report** only | No |

D17 to D24 are documentation or policy matters on Cosmian's side and need
nothing from the library; they are listed at the end with a one-line issue
each.

---

### Already done

Three accommodations for this server were in the library before this work.
The suite confirms all three are still needed with 5.30.0.

| What the server does | What the library does | Where |
|---|---|---|
| Answers a KMIP 3.0 request with a message that says 3.0 and has the 2.x layout. | `Client::negotiate` takes an unreadable answer as a refusal of that version and tries the next. | `crates/kmipkit/src/client/mod.rs`, `INTEROP` block |
| JSON: rejects masks written as bit names. | The JSON encoder wrote masks as numbers; the decoder reads both. Since 2026-12-09, the setting `MaskNames::Number`, in the profile (see [Status](#status)). | `profiles/cosmian-kms/profile.yaml`, row `mask_names` |
| JSON responses: enumeration names that differ from the normalized ones in underscores. | The JSON and XML decoders accept a name that matches exactly one value once underscores are ignored. | `crates/kmipkit/src/spec/mod.rs`, `enumeration_names` |

The third one covers reading only. Its counterpart for writing is D1.

---

### For D1: JSON: enumeration names with an underscore are rejected

**Problem.** Eviden KMS rejects `"SHA_256"`, `"PKCS_8"`, `"X_509"`, `"P_256"`...,
which are the names Profiles 2.1 §5.5.1.1 prescribes. It accepts the number,
the hexadecimal string, and the name without the underscore. About 160 of the
checks of each configuration failed over JSON for this reason alone in the run
of 2026-12-08, when masks were written as numbers (the *Pass, flexible only*
column then; since masks are written by name by default, that column also
counts every check that sends a mask, K2).

**Library change, option A (recommended): write enumerations as hexadecimal
strings in JSON.**
- Where: `crates/kmipkit/src/codec/json.rs`, `value_json`, the arm for
  `Value::Enumeration`, which today calls `enumeration_text` in
  `crates/kmipkit/src/codec/mod.rs`. XML keeps the names.
- Behaviour: `"value":"0x00000006"` instead of `"value":"SHA_256"`. It is the
  same decision already taken for masks (numbers instead of names), and it
  leaves the decoder as it is.
- Sent to compliant servers? Yes, in another form the standard gives the same
  standing: Profiles 2.1 §5.5.1.6.7 lists number, hexadecimal string and
  CamelCase text.
- Risk: low for interoperability (a JSON server must read all three forms);
  the cost is legibility of requests in logs and in `raw_json`, and any
  existing test that compares JSON request text would need its expected text
  updated. A server that only reads names would break; none is known, and it
  would be as non-compliant as Eviden KMS is today.

**Option B: a client option** (`json_enumerations(Names | Hex)`, default
names). No change for other servers; every Eviden KMS user must know to set it.
The rule of `docs/interop.md` asks for an option only when the accommodation
changes what compliant servers receive "in a way they could reject"; a
hexadecimal enumeration is not such a case, so the rule allows option A as the
default.

**Option C: write the names without underscores.** Rejected: it sends
something the standard does not define to every server.

**Upstream issue (draft).**
> **JSON TTLV: standard enumeration names containing an underscore are
> rejected (`SHA_256`, `PKCS_8`, `X_509`, `P_256`)**
>
> A JSON request with `{"tag":"HashingAlgorithm","type":"Enumeration","value":"SHA_256"}`
> fails with `Unknown enumeration value: "SHA_256" for HashingAlgorithm`;
> `"SHA256"`, `"0x00000006"` and `6` work. KMIP Profiles 2.1 §5.5.1.1
> (Normalizing Names) replaces non-word characters with an underscore, so the
> normative names are `SHA_256`, `PKCS_8`, `X_509`, `P_256`, `HMAC_SHA256`...
> The server also writes the names without the underscore in its responses.
> Please accept (and ideally emit) the normalized names. Seen in 5.30.0.

**Recommendation.** Option A, and file the issue. Option A also removes D2
and makes the JSON transport as useful as TTLV against this server. If the
legibility of names matters more than Eviden KMS over JSON, take option B.

### For D2: JSON: the *ID Placeholder* in a batch

**Problem.** Over JSON, `{"tag":"UniqueIdentifier","type":"Enumeration","value":"IDPlaceholder"}`
is taken as an identifier whose text is "IDPlaceholder" (`Object Not Found`).
The enumeration is standard in KMIP 2.0 and 2.1 (Spec 2.1 §4.58 and §11.58;
Spec 2.0 §4.51 and §11.56) and its normalized name is `IDPlaceholder`. Over
TTLV it works; over JSON it works as the number 1 or by omission.

**Library change, option A: none specific; adopt D1's option A.** With
enumerations as hexadecimal strings the placeholder travels as
`"0x00000001"`. Verified both ways: the suite's check passes the flexible way
(which writes that form), and a batch *Create* + *Activate* sent by hand with
`curl` and `"value":"0x00000001"` answers Success for both items.

**Option B: write the placeholder by omission in KMIP 2.x.**
- Where: `crates/kmipkit/src/protocol/identifier.rs`, `Identifier::encode`
  cannot omit by itself (it returns an item); the omission would go in the
  operations' `encode`, for `Identifier::Placeholder` of value *ID Placeholder*
  when the version is 2.0 or 2.1. Roughly one line per operation with an
  identifier, or one helper in `protocol/fields.rs`.
- Behaviour: in 2.x the *Unique Identifier* is left out ("If omitted, then the
  ID Placeholder value is used by the server", Spec 2.1 §6.1.1 and the other
  operations); in 3.0, where omission no longer exists, the enumeration is
  written as today.
- Sent to compliant servers? Yes: a different, equally standard form in 2.x,
  in all three encodings.
- Risk: medium. It is the older and more widely implemented form, so it is
  unlikely to break a server; but it touches every operation, makes 2.x and
  3.0 differ where they need not, and does not cover the other values of the
  enumeration (*Unique Identifier* of *Locate*, of *Certify*...), which keep
  failing over JSON.

**Option C: nothing; document "over JSON with Eviden KMS, use omission"** (the
caller passes no identifier). Possible only where the API lets the identifier
be absent.

**Upstream issue (draft).**
> **JSON TTLV: `UniqueIdentifier` of type Enumeration (`IDPlaceholder`) is
> read as a text identifier**
>
> In a batch Create + Activate over JSON, an Activate with
> `{"tag":"UniqueIdentifier","type":"Enumeration","value":"IDPlaceholder"}`
> fails with `Object_Not_Found: object not found for identifier
> IDPlaceholder`. The same batch works in binary TTLV, and in JSON with
> `"value":1` or with the Unique Identifier omitted. KMIP 2.1 §4.58 allows the
> Unique Identifier to be an Enumeration (§11.58, ID Placeholder = 1). The
> JSON reader seems to ignore `"type":"Enumeration"` when the value is a
> string. Seen in 5.30.0.

**Recommendation.** Option A (it comes free with D1) and file the issue. Take
option B only if D1's option A is rejected.

### For D3: JSON: enumeration names in responses that cannot be read

**Problem.** The server writes `PKCS1v15` (normalized: `PKCS1V1_5`), and names
of its own for extension values: `CURVEED25519`, `CURVEED448`,
`OpenPgpSecretKey`, and an *Opaque Data Type*. The library fails to decode the
whole response ("the response is not valid KMIP JSON"; "not a KMIP
message" before 2026-12-09). Affects: *Get* of a key wrapped with
RSA PKCS#1 v1.5, of Ed25519 and Ed448 public keys, of PGP keys and of opaque
objects, over JSON only.

**Library change, option A: make the comparison of names case-insensitive as
well as underscore-insensitive.**
- Where: `crates/kmipkit/src/spec/mod.rs`, the `value_of` closure of
  `enumeration_names` (the existing `INTEROP` block).
- Behaviour: `PKCS1v15` would match `PKCS1V1_5`. It keeps the rule "accepted
  only if exactly one value matches".
- Sent to compliant servers? No (reading only).
- Risk: low; it fixes one of the four names.

**Option B: read an unknown enumeration name as an unknown value instead of
failing.** Not possible: a name with no number cannot be represented (the
library keeps unknown values by number), and inventing one would corrupt a
re-encoding. Rejected.

**Option C: error class.** Independently of the above, report a response that
arrived whole and cannot be decoded as a protocol error and not as
`transport::Error::Encoding`. Where: the HTTPS transport in
`crates/kmipkit/src/transport/` and its mapping in `client/mod.rs`. No effect
on the wire. **Done:** the transport reports it as
`transport::Error::DecodeText`, and the client as `Error::DecodeText`.

**Upstream issue (draft).**
> **JSON TTLV responses use non-normalized or non-standard enumeration names
> (`PKCS1v15`, `CURVEED25519`, `OpenPgpSecretKey`)**
>
> In JSON responses, Padding Method is written `PKCS1v15` (KMIP Profiles 2.1
> §5.5.1.1 gives `PKCS1V1_5`), and vendor extension values are written with
> ad-hoc names (`CURVEED25519`, `CURVEED448` for Recommended Curve,
> `OpenPgpSecretKey` for Key Format Type, a name for Opaque Data Type). A
> client that follows the Profiles cannot map these names to values. Extension
> values have no normative name and should be written as hexadecimal strings
> (§5.5.1.6.7). Seen in 5.30.0.

**Recommendation.** File the issue. Option A is cheap and harmless; option C
is worth doing for its own sake. With the profile, or with the product
declared (`.vendor(..)`), the library reads the extension names of the curves, of the PGP
key and of the opaque data. From KMIPKit 1.5.0 on it reads `PKCS1v15` too. One name still
fails over JSON, `THREE_DES`: until Cosmian fixes it, a 3DES key must be read over TTLV.

### For D4: JSON: tag name `PKCS_12FriendlyName`

**Problem.** The normalized tag name of *PKCS#12 Friendly Name* is not
recognised over JSON: *Add Attribute* is refused and *Create* drops the
attribute silently. Over TTLV it works.

**Library change.** The only possible one is writing tags as hexadecimal
strings in JSON (`"tag":"0x420100"` style, Profiles 2.1 §5.5.1.6), in
`crates/kmipkit/src/codec/json.rs`. It would make JSON requests unreadable for
people, for one attribute of one server. Sent to compliant servers: yes.
Risk: low technically, high in legibility.

**Upstream issue (draft).**
> **JSON TTLV: attribute `PKCS_12FriendlyName` is not recognised**
>
> AddAttribute with `{"tag":"PKCS_12FriendlyName",...}` fails with `unknown
> variant PKCS_12FriendlyName`, and a Create carrying it succeeds but the
> attribute is not stored. `PKCS_12FriendlyName` is the normalized name of
> "PKCS#12 Friendly Name" (KMIP Profiles 2.1 §5.5.1.1). It works in binary
> TTLV. Same family as the enumeration names with underscores. Seen in 5.30.0.

**Recommendation.** Report only. No library change.

### For D5: JSON: the vendor structure of *Certify*

**Problem.** Inferred, not isolated: the structure Cosmian requires for
*Certify* (D13), sent over JSON with its tag as a hexadecimal string, is not
recognised. Everything that needs a certificate made by the server fails over
JSON.

**Recommendation.** Nothing now. It disappears if Cosmian accepts the standard
certificate attributes (D13). Mention it in the D13 issue.

**Update, 2026-12-08.** Isolated: the server reads its tag in JSON only by
name. With `ExtensionNames::ByName` *Certify* passes over JSON.

---

### For D6: *Short Unique Identifier* is a Text String

**Problem.** Every object has a *Short Unique Identifier* that the server
sends as a Text String; the standard says "SHALL be a 32 byte byte string"
(Spec 2.1 §4.56, Spec 2.0 §4.49). The library rejects the whole response, so
`export` and `get_attributes` without a list of names never work against this
server, in any encoding. It is the discrepancy with the largest effect on the
library's users.

**Library change, option A (recommended): keep an attribute that cannot be
read instead of failing.**
- Where: the attribute decoder in `crates/kmipkit/src/protocol/attributes/mod.rs`
  (the table that maps `ShortUniqueIdentifier(Vec<u8>) = ByteString`, and the
  function that reads a list of attributes).
- Behaviour: when an attribute of a response has a known tag and a type or
  content the standard does not allow, it is kept as an "unread" attribute
  (tag plus the raw item) and the rest of the response is read normally. The
  typed accessors do not return it; a method lists the unread ones. Strictness
  stays for requests and for everything that is not an attribute.
- Sent to compliant servers? No.
- Risk: low to medium. A malformed attribute no longer raises an error, so a
  caller that needs that attribute must look at the unread list; the default
  becomes lenient reading, which is the usual robustness rule. It solves D6,
  D7 and D9 at once, and future cases, without a line per server.

**Option B: accept this attribute as a Text String.** One `INTEROP` exception
in the same table: `ShortUniqueIdentifier` read from Byte String or Text
String (kept as the bytes of the text, or in a new variant). Smallest change;
needs a twin for D7 and another for D9.

**Option C: nothing.** Users ask for named attributes and use `get` instead
of `export`. The suite's `tolerable` helper (`verifications/runners/rust/src/kit.rs`) shows the
rewriting a caller would otherwise need.

**Upstream issue (draft).**
> **`ShortUniqueIdentifier` is returned as a Text String; KMIP requires a
> 32-byte Byte String**
>
> GetAttributes and Export return `ShortUniqueIdentifier` with type
> TextString. KMIP 2.1 §4.56 (2.0 §4.49): "The Short Unique Identifier SHOULD
> be generated as a SHA-256 hash of the Unique Identifier and SHALL be a 32
> byte byte string." Strict clients reject the whole response, which makes
> Export and a full GetAttributes unusable for them. Seen in 5.30.0, TTLV and
> JSON.

**Recommendation.** Option A and file the issue. If option A is judged too
large now, option B for D6 and D7 as a stopgap.

### For D7: Intervals returned as Long Integer

**Problem.** *Protection Period* (Spec 2.1 §4.43), *Rotate Interval* (§4.51)
and *Rotate Offset* (§4.54) are Interval in the standard; the server accepts
them as Interval and returns them as Long Integer. The library rejects the
response (`Protection Period must be a Interval, found a Long Integer`).

**Library change.** Covered by D6's option A (the attribute would be kept
unread). Specific alternative: in
`crates/kmipkit/src/protocol/attributes/mod.rs`, read these three from
Interval or from a Long Integer that fits in 32 bits, with an `INTEROP` block.
Sent to compliant servers: no. Risk: low.

**Upstream issue (draft).**
> **`ProtectionPeriod`, `RotateInterval` and `RotateOffset` are returned as
> Long Integer instead of Interval**
>
> These attributes are accepted as Interval in Create/AddAttribute and come
> back from GetAttributes as LongInteger. KMIP 2.1 §4.43, §4.51 and §4.54
> define them as Interval. Seen in 5.30.0, TTLV and JSON.

**Recommendation.** With D6: option A there, or the specific alternative here.
File the issue.

### For D8: *Rotate Name* must be a Text String

**Problem.** KMIP 2.1 defines *Rotate Name* as a structure (Spec 2.1 §4.53,
Table 135); the server only parses a Text String (the KMIP 3.0 shape) and then
requires it to equal the key's own *Unique Identifier*.

**Library change.** Writing the 3.0 shape in a 2.1 message for this server.
Where: `RotateName` in `crates/kmipkit/src/protocol/attributes/structures.rs`.
Sent to compliant servers: yes, and it would be wrong for them. Risk: high.
Even then the second restriction makes the attribute useless as a name.

**Upstream issue (draft).**
> **`RotateName` is parsed as a Text String in KMIP 2.1; the standard defines
> a structure**
>
> A KMIP 2.1 Create with RotateName as the structure of §4.53 (Rotate Name
> Value, Rotate Name Type) fails with `expected a TextString value in TTLV;
> tag='RotateName' actual=Structure`. Sent as a Text String it is refused
> unless it equals the key's Unique Identifier, a restriction the standard
> does not have. Seen in 5.30.0.

**Recommendation.** Report only. No library change.

### For D9: KMIP 2.1 attributes in KMIP 2.0 responses

**Problem.** In a KMIP 2.0 exchange the server returns attributes that only
exist from 2.1 (*Rotate Generation*, Spec 2.1 §4.50). Hidden behind D6 today.

**Library change.** Covered by D6's option A if "not defined in this version"
is treated like "unreadable" for attributes of a response. Where: the same
decoder. Sent to compliant servers: no. Risk: low.

**Upstream issue.** One line inside the D6 issue: "KMIP 2.0 responses also
include 2.1-only attributes such as RotateGeneration."

**Recommendation.** Solve it together with D6.

**Update, 2026-12-30.** 5.31.0 no longer does it
([D9](#d9-kmip-21-attributes-in-kmip-20-responses)). Option A of D6 stays, for 5.30.0 and
for other servers.

---

### For D10: *Sign* with PKCS#1 v1.5 padding returns an RSASSA-PSS signature

**Problem.** With {*Padding Method* PKCS1 v1.5, *Hashing Algorithm*} the
server answers Success with a PSS signature. With *Digital Signature
Algorithm* (for example SHA-256 with RSA Encryption) it signs PKCS#1 v1.5
correctly.

**Library change.** None is appropriate: the request is right and the library
must not rewrite cryptographic parameters behind the caller. What can be done
without touching the wire is documentation: in the rustdoc of `sign`
(`crates/kmipkit/src/client/calls/cryptography.rs`) and in `docs/interop.md`,
say that with Eviden KMS the scheme must be named with *Digital Signature
Algorithm*.

**Upstream issue (draft).**
> **Sign: Padding Method `PKCS1 v1.5` is ignored and an RSASSA-PSS signature
> is returned**
>
> Sign with an RSA private key and CryptographicParameters {PaddingMethod
> PKCS1v15, HashingAlgorithm SHA256} returns Success, but the signature only
> verifies as RSASSA-PSS/SHA-256, not as RSASSA-PKCS1-v1_5 (checked with
> OpenSSL). With DigitalSignatureAlgorithm SHA256WithRSAEncryption the result
> is a correct PKCS#1 v1.5 signature. A silent change of scheme breaks
> verification by third parties; the request should be honoured or refused.
> Seen in 5.30.0, SHA-1/256/384/512.

**Recommendation.** Report, with priority: it is the only finding where the
server returns a wrong cryptographic result with a success status. Add the
documentation note.

### For D11: ECDSA ignores the *Hashing Algorithm*

**Problem.** P-384 and P-521 keys with {ECDSA, SHA-384 or SHA-512} produce
ECDSA over SHA-256. *Digital Signature Algorithm* is honoured.

**Library change.** None; same documentation note as D10.

**Upstream issue (draft).**
> **Sign: Hashing Algorithm is ignored for ECDSA (always SHA-256) unless
> Digital Signature Algorithm is given**
>
> Sign with a P-384 key and CryptographicParameters {CryptographicAlgorithm
> ECDSA, HashingAlgorithm SHA384} returns a signature that verifies with
> SHA-256 only. With DigitalSignatureAlgorithm ECDSAWithSHA384 the hash is
> honoured. Same for P-521/SHA-512. Seen in 5.30.0.

**Recommendation.** Report (it can go in the same issue as D10).

### For D12: *Locate* ignores attributes it does not index

**Problem.** *Locate* by any of some twenty attributes (dates, *Cryptographic
Usage Mask*, *Sensitive*, *Extractable*, *Comment*, *Vendor Attribute*...)
returns objects that do not match, against "Returned objects SHALL match all
of the attributes in the request" (Spec 2.1 §6.1.28, Spec 2.0 §6.1.27).

**Library change.** None on the wire. A client-side filter (a *Get
Attributes* per result) would hide the defect at the cost of N more requests
and is not the library's job. Document it in `docs/interop.md`: with Eviden KMS,
trust *Locate* only for *Name*, *Object Group*, *Link*, *Application Specific
Information*, *State*, type, algorithm and length.

**Upstream issue (draft).**
> **Locate silently ignores attributes it cannot filter on and returns
> non-matching objects**
>
> Locate with, for example, `Sensitive=true`, a `DeactivationDate`, a
> `CryptographicUsageMask` or a `VendorAttribute` returns objects that do not
> have that value. KMIP 2.1 §6.1.28: "Returned objects SHALL match all of the
> attributes in the request." A client that acts on the result (for example
> destroying expired keys) gets the wrong set. Please filter on them or refuse
> the request. Seen in 5.30.0.

**Recommendation.** Report; add the documentation note.

### For D13: *Certify* needs a vendor structure

**Problem.** The subject of the certificate must travel in a structure with a
Cosmian extension tag; the standard attributes *Certificate Subject CN*, *O*,
*C* (Spec 2.1 §4.6, Table 39) are refused. The library has no type for that
structure, but it can carry any item as an attribute, and the suite builds it
that way (`cosmian_subject` in `verifications/runners/rust/src/checks/operations.rs`), over TTLV.

**Library change (optional): a vendor helper.** Nothing is needed to send the
structure, as the suite shows. A named helper for it would live outside the
protocol modules (for example a `vendor::cosmian` module) so the core keeps to
the standard. Sent to compliant servers: no (only when called). Risk: low;
cost: a vendor-specific surface to maintain.

**Upstream issue (draft).**
> **Certify does not accept the KMIP 2.x certificate attributes (Certificate
> Subject CN/O/C...)**
>
> Certify of a public key with attributes CertificateSubjectCN,
> CertificateSubjectO and CertificateSubjectC fails with `Certify from
> Subject: the subject name is not found in the attributes`; the subject is
> only read from the vendor structure `CertificateAttributes` (tag 0x540001).
> KMIP 2.1 §4.6 defines these fields as individual attributes. Over JSON the
> vendor structure is not recognised when its tag is written in hexadecimal.
> Seen in 5.30.0.

**Recommendation.** Report. Decide on the vendor helper only if Cosmian
certificates become a real use case; until then `docs/interop.md` can point to
the suite's `cosmian_subject` as the recipe.

### For D14 and D15: Attributes the server does not set

**Problem.** Not returned for certificates: *X.509 Certificate Identifier*,
*Issuer*, *Subject* (Spec 2.1 §4.61 to §4.63, "SHALL be set by the server"),
*Digital Signature Algorithm* (§4.22), *Certificate Subject CN* / *Issuer CN*.
Not returned at all: *Lease Time* (§4.30), *Opaque Data Type* (§4.37).

**Library change.** None possible: the data is not there. A caller can parse
the certificate itself.

**Upstream issue (draft).**
> **Certificates: X.509 Certificate Identifier/Issuer/Subject and Digital
> Signature Algorithm attributes are never set**
>
> After Register or Certify of an X.509 certificate, GetAttributes does not
> return X509CertificateIdentifier, X509CertificateIssuer,
> X509CertificateSubject, DigitalSignatureAlgorithm, nor the Certificate
> Subject/Issuer CN attributes, which KMIP 2.1 §4.61-§4.63 and §4.22 say the
> server SHALL set; the README lists them as supported. LeaseTime (§4.30) and
> OpaqueDataType (§4.37) are likewise never returned. Seen in 5.30.0.

**Recommendation.** Report only.

### For D16: *Asynchronous Indicator* Mandatory

**Problem.** A request with Mandatory is performed synchronously and answered
with Success; the standard says the server "SHALL process all batch items in
the request asynchronously" (Spec 2.1 §11.3, Table 431) and the server has no
*Poll*.

**Library change.** None. The library returns the result it was given, which
is the useful behaviour. Making it fail because the answer was not *Operation
Pending* would punish the caller for the server's leniency.

**Upstream issue (draft).**
> **Asynchronous Indicator `Mandatory` is silently processed synchronously**
>
> A request whose header has AsynchronousIndicator=Mandatory is executed and
> answered with Success and no Asynchronous Correlation Value. KMIP 2.1 §9.2
> and §11.3 require asynchronous processing for Mandatory; since Poll and
> Cancel are not supported, the request should be refused. Seen in 5.30.0.

**Recommendation.** Report only, low priority.

---

### Documentation and policy points (no library change)

One issue for Cosmian's documentation would cover them. Draft title: **README
/ KMIP support tables: several entries do not match 5.30.0 behaviour**. Lines
for its body:

| # | Line for the issue |
|---|---|
| D17 | *Get* of a Deactivated key answers `Permission Denied: DENIED` while a Compromised key can be read; documented in the *Get* page but not in the README, and the reason is not informative. |
| D18 | Split keys: only XOR is implemented (polynomial methods "not yet implemented"), parts are Sensitive and cannot be retrieved with *Get*, and *Register* of a Split Key is refused; the tables mark all as supported. |
| D19 | *Set Constraints* answers "requires a configured Crypto Officer" on a server with no roles, where the documentation says any authenticated user may. |
| D20 | "RSA-OAEP with AES-128-GCM" via *Encrypt* (RSA key, algorithm AES) answers *General Failure*; it works only as key wrapping. |
| D21 | *Create Key Pair* EC with length 256 and no curve returns an X25519 key; state the default or refuse. |
| D22 | ML-KEM, ML-DSA and SLH-DSA use KMIP 3.0 algorithm values in 2.x messages; say so, since 3.0 itself is not offered. |
| D23 | *NIST Key Type* and *Rotate Automatic* are creation-only. |
| D24 | ChaCha20 takes an 8-byte nonce only; 3DES keys of 112/168 bits and no 3DES encryption; public keys cannot be exported as X.509; *Register* of a Certificate Request is not supported; *Ping* and *Log* work and are missing from the operations table; *Wrapping Method* MAC/sign and *Get* of a registered DSA public key answer *General Failure* instead of a refusal. |
| D27 | In a batch, *Encrypt* whose *Data* is the enumeration *Data* (Spec 2.1 §7.9, Table 360) encrypts the byte of the enumeration instead of the output it names; it should use that output or refuse with *Invalid Field*. |
| D28 | *Rotate Automatic* is stored and not acted on unless `--auto-rotation-check-interval-secs` is set; say so where the attribute is documented. |
| D29 | An object just registered has no *Last Change Date* (Spec 2.1 Table 87: "SHALL always have a value", set by *Register*). |
| D30 | A request with two *Application Specific Information* is refused as a duplicate field; the attribute allows multiple instances (Spec 2.1 §4.4). |

For the library the only action is to copy the useful ones (D17, D18, D21,
D22) into the Cosmian section of `docs/interop.md`.

### Corrections to the library's own documents

Independent of any decision above:

1. `docs/interop.md`, Cosmian table, row on enumeration names: replace "The
   encoders write the normalized name, which the server accepts" by the facts
   of D1.
2. `docs/interop.md`, row on `IDPlaceholder` ("Open: nothing yet"): point to
   D2 and to the decision taken.
3. `docs/interop.md`, "Not exercised yet against this server": replace by a
   link to `docs/interop/`.

### Suggested order

1. D1 option A (enumerations as hexadecimal strings in JSON): one function,
   brings JSON from about 220 to about 380 passing checks per configuration,
   and closes D2.
2. D6 option A (unread attributes), which also closes D7 and D9 and makes
   `export` and a full `get_attributes` work in every encoding.
3. D3 options A and C (small).
4. File the upstream issues: D10/D11 first, then D1/D2/D3/D4 as one family,
   D6/D7/D9, D12, D13/D14, and the documentation list.
5. Run the suite again after each step: the generated report shows the effect
   row by row.

<!-- The list below is copied from the report by `cargo xtask server-pages`. -->

## Every check

One line per check: what was sent and, when the check noted something, what the server answered. "pass" without more means every configuration passed the standard way.

### Operations by KMIP version

- <a id="check-1-activate"></a>**Activate**
    - *a Pre-Active key*. Sent: Create; Activate; Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- <a id="check-1-add-attribute"></a>**Add Attribute**
    - *a single-valued attribute not yet set*. Sent: Create; Add Attribute (Comment); Get Attributes (Comment).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *another instance of a multi-valued attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes (Name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- <a id="check-1-adjust-attribute"></a>**Adjust Attribute**
    - *increment an Interval*. Sent: Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes.
        - every configuration: server refuses Adjust Attribute: Operation Not Supported: Operation not supported by this server: AdjustAttribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-1-archive"></a>**Archive**
    - *a key*. Sent: Create; Archive.
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-1-cancel"></a>**Cancel**
    - *an unknown Asynchronous Correlation Value*. Sent: Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - every configuration: server refuses Cancel: Operation Not Supported: Operation not supported by this server: Cancel
- <a id="check-1-certify"></a>**Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get of the certificate and of the public key; compare the subject and the key.
        - every configuration: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign\|CertificateSign (should start with 0x) at line 1 column 873
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; the subject and the public key are those of the request; verify the signature with the issuer's certificate.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign\|CertificateSign (should start with 0x) at line 1 column 874
        - noted: the subject is in the structure of the vendor
        - noted: subject: [countryName = "ES", organizationName = "KMIPKit interoperability", commonName = "\<name\>"]
    - *a PKCS#10 certificate request, signed by an authority of the server*. Sent: Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject and the public key are those of the request.
        - every configuration: server refuses Certify a certificate request: Feature Not Supported: Not Supported: Certify: issuing a certificate from a CSR requires an issuer; set a Link of type PrivateKeyLink to the issuer private key (and CertificateLink to the issuer certificate) in the request Attributes
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
        - noted: the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- <a id="check-1-check"></a>**Check**
    - *Cryptographic Usage Mask*. Sent: Create (Encrypt\|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, or return a mask and no Unique Identifier).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: Check (Sign) refused with Incompatible Cryptographic Usage Mask
- <a id="check-1-create"></a>**Create**
    - *AES-256 symmetric key*. Sent: Create (Symmetric Key, AES, 256, Encrypt\|Decrypt, Name); Get; Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
- <a id="check-1-create-credential"></a>**Create Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
    - *a certificate*. Sent: Create Credential (Certificate: X.509); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
- <a id="check-1-create-group"></a>**Create Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
- <a id="check-1-create-key-pair"></a>**Create Key Pair**
    - *RSA-2048*. Sent: Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- <a id="check-1-create-split-key"></a>**Create Split Key**
    - *a new key, XOR*. Sent: Create Split Key (3 parts, threshold 3, XOR, AES-256); Get Attributes (Object Type) of each part.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Split Key: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 852
    - *an existing key, XOR*. Sent: Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); Get Attributes of each part (Object Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *a new key, Polynomial Sharing GF(2^8)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^8), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf28 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - noted: the standard way: server refuses Create Split Key: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *a new key, Polynomial Sharing GF(2^16)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^16), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf216 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - noted: the standard way: server refuses Create Split Key: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 872
    - *a new key, Polynomial Sharing Prime Field*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing Prime Field, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingPrimeField (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - noted: the standard way: server refuses Create Split Key: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 876
- <a id="check-1-create-user"></a>**Create User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
- <a id="check-1-deactivate"></a>**Deactivate**
    - *an Active key*. Sent: Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State).
        - KMIP 2.0, every transport: not in this version: Deactivate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivate does not exist in KMIP 2.1
- <a id="check-1-decapsulate"></a>**Decapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate; Decapsulate with the private key; Get both Secret Data, which must be two objects with the same secret.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate; Decapsulate with the private key; Get both Secret Data, which must be two objects with the same secret.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
- <a id="check-1-decrypt"></a>**Decrypt**
    - *AES-256-GCM, encrypted here*. Sent: Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-1-delegated-login"></a>**Delegated Login**
    - *rights over one operation*. Sent: Delegated Login (Rights: Operations [Get]).
        - every configuration: server refuses Delegated Login: Operation Not Supported: Operation not supported by this server: DelegatedLogin
- <a id="check-1-delete-attribute"></a>**Delete Attribute**
    - *by Attribute Reference*. Sent: Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute Reference: Comment); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *by Current Attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute (Current Attribute: the second Name); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- <a id="check-1-derive-key"></a>**Derive Key**
    - *PBKDF2 with HMAC-SHA256*. Sent: Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- <a id="check-1-destroy"></a>**Destroy**
    - *a Pre-Active key*. Sent: Create; Get; Destroy; Get (must fail); Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: Get after Destroy: Object Destroyed
    - *an Active key is refused*. Sent: Create; Activate; Destroy (must fail).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: refused with Wrong Key Lifecycle State
- <a id="check-1-discover-versions"></a>**Discover Versions**
    - *without a list*: pass. Sent: Discover Versions with no Protocol Version.
        - noted: versions: 2.1, 2.0, 1.4, 1.3, 1.2, 1.1, 1.0
    - *with the client's list*: pass. Sent: Discover Versions with Protocol Version 3.0, 2.1, 2.0.
- <a id="check-1-encapsulate"></a>**Encapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate with the public key (1088 bytes of Data); Get the new Secret Data.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate with the public key (256 bytes of Data); Get the new Secret Data.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
- <a id="check-1-encrypt"></a>**Encrypt**
    - *AES-256-GCM, IV from the server*. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-1-export"></a>**Export**
    - *a symmetric key with its attributes, as the library reads it*. Sent: Register (AES-256); Activate; Export.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: library error at Export: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Short Unique Identifier) (Short Unique Identifier must be a Byte String, found a Text String)
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *a symmetric key with its attributes, accepting a Text String as Short Unique Identifier*. Sent: Register (AES-256); Activate; Export.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-1-get"></a>**Get**
    - *a Deactivated key*. Sent: Create; Activate; Revoke (Cessation of Operation), or Deactivate in KMIP 3.0; Get.
        - every configuration: server refuses Get: Permission Denied: DENIED
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *a Compromised key*. Sent: Create; Activate; Revoke (Key Compromise); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *AES-256 symmetric key*. Sent: Register (Symmetric Key, Raw key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-1-get-attribute-list"></a>**Get Attribute List**
    - *a symmetric key*. Sent: Create; Get Attribute List.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: attributes: Unique Identifier, Object Type, Cryptographic Algorithm, Cryptographic Length, Always Sensitive, Cryptographic Usage Mask, Digest, Extractable, Fresh, Initial Date, Last Change Date, Name, Never Extractable, Original Creation Date, Random Number Generator, Sensitive, State, Key Format Type, Short Unique Identifier
- <a id="check-1-get-attributes"></a>**Get Attributes**
    - *named attributes*. Sent: Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Name, Object Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *all attributes, as the library reads them*. Sent: Create; Get Attributes with no Attribute Reference.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Short Unique Identifier) (Short Unique Identifier must be a Byte String, found a Text String)
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: attributes: Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Extractable, Fresh, Initial Date, Key Format Type, Last Change Date, Name, Never Extractable, Object Type, Original Creation Date, Random Number Generator, Sensitive, State, Unique Identifier
    - *all attributes, accepting a Text String as Short Unique Identifier*. Sent: Create; Get Attributes with no Attribute Reference.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: attributes: Always Sensitive, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Digest, Extractable, Fresh, Initial Date, Key Format Type, Last Change Date, Name, Never Extractable, Object Type, Original Creation Date, Random Number Generator, Sensitive, Short Unique Identifier, State, Unique Identifier
- <a id="check-1-get-constraints"></a>**Get Constraints**
    - *with no constraints set by the client*. Sent: Get Constraints.
        - KMIP 2.0, every transport: not in this version: Operation Get Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
        - noted: 0 constraints of the server
- <a id="check-1-get-usage-allocation"></a>**Get Usage Allocation**
    - *a key with Usage Limits*. Sent: Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10).
        - every configuration: server refuses Get Usage Allocation: Operation Not Supported: Operation not supported by this server: GetUsageAllocation
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-1-hash"></a>**Hash**
    - *SHA-256*. Sent: Hash (SHA-256); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- <a id="check-1-import"></a>**Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *Replace Existing*. Sent: Import (new identifier); Import again with Replace Existing and other material; Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Import: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 778
        - noted: a second Import without Replace Existing: Object Already Exists
    - *a Deactivated key of another server, with its dates*. Sent: Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation Date; Alternative Name); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Import: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 778
- <a id="check-1-interop"></a>**Interop**
    - *Begin*. Sent: Interop (Begin, an identifier).
        - every configuration: server refuses Interop: Operation Not Supported: Interop is disabled
- <a id="check-1-join-split-key"></a>**Join Split Key**
    - *the threshold of the parts of an existing key, XOR*. Sent: Register (AES-256); Create Split Key (of that key, 3 parts, threshold 3, XOR); Join Split Key (3 parts); Get; compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^8)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^8)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf28 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingGf216 (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Feature Not Supported: Not Supported: CreateSplitKey: split_key_method PolynomialSharingPrimeField (M-of-N polynomial sharing) is not yet implemented; only XOR (n-of-n) is supported. Use split_key_method=XOR with split_key_threshold == split_key_parts.
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-1-locate"></a>**Locate**
    - *by Name*. Sent: Create with a Name; Locate (Name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *by several attributes*. Sent: Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); Locate (Name and another value of each of the other three in turn, which must find nothing).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *Maximum Items and Offset Items*. Sent: Create three keys with one Application Specific Information; Locate (the attribute) with Maximum Items 2, then Offset Items 2.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
        - noted: Located Items: None
    - *without Maximum Items: the server's own limit, and Offset Items past it*: pass. Sent: Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate again with Offset Items.
        - noted: every object came back: 101
    - *by State*. Sent: Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *by Activation Date*. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 761
    - *by Alternative Name*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 892
    - *by Application Specific Information*. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Create another without it; Locate (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 883
    - *by Comment*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 759
    - *by Contact Information*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 769
    - *by Cryptographic Parameters*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 848
    - *by Cryptographic Usage Mask*. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|WrapKey (should start with 0x) at line 1 column 682
    - *by Deactivation Date*. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 763
    - *by Description*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 767
    - *by Extractable*. Sent: Create (AES-256, the attribute Extractable(false)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 735
    - *by Link*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Create another without it; Locate (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 854
    - *by Name, beside a key without it*. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 853
    - *by NIST Key Type*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 762
    - *by Object Group*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Create another without it; Locate (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 756
    - *by PKCS#12 Friendly Name*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 767
    - *by Process Start Date*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 763
    - *by Protect Stop Date*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 762
    - *by Protection Level*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 744
    - *by Protection Period*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 741
    - *by Protection Storage Mask*. Sent: Create (AES-256, Protection Storage Masks: Software, Hardware); Get Attributes (the attribute); Locate (the attribute); Locate (the other mask, which must not find it).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Create: Invalid Message: Failed to parse RequestMessage: invalid type: map, expected struct ProtectionStorageMasks
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Invalid Message: invalid type: map, expected struct ProtectionStorageMasks
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
    - *by Quantum Safe*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 734
    - *by Rotate Automatic*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 738
    - *by Rotate Interval*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 739
    - *by Rotate Name*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Field: Invalid Request: Create: rotate_name ('kmipkit-interop-rotated') must equal the key's unique_identifier ('\<id\>') — set the key ID to the keyset name at creation time
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 873
        - noted: the Rotate Name is the Unique Identifier of the object: a rule of the server
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 736
    - *by Sensitive*. Sent: Create (AES-256, the attribute Sensitive(true)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 732
    - *by Usage Limits*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 839
    - *by Vendor Attribute*. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: [AttributeValue: (hidden)] })); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 913
- <a id="check-1-log"></a>**Log**
    - *a message*: pass. Sent: Log with a Log Message.
- <a id="check-1-login"></a>**Login**
    - *a ticket that authenticates later requests*. Sent: Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); Create with the Ticket as the only Credential.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 1238
        - noted: the server also does it without a Credential (it knows the client by its TLS certificate, or asks for none): that it reads the ticket is not proved
        - noted: ticket of 32 bytes
- <a id="check-1-logout"></a>**Logout**
    - *the ticket stops working*. Sent: Login; Create with the Ticket as the only Credential; Logout (Ticket); the same Create (must fail).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 1238
        - noted: after Logout the ticket is refused with Invalid Ticket
- <a id="check-1-mac"></a>**MAC**
    - *HMAC-SHA256*. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- <a id="check-1-mac-verify"></a>**MAC Verify**
    - *HMAC-SHA256, computed here*. Sent: Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- <a id="check-1-modify-attribute"></a>**Modify Attribute**
    - *a single-valued attribute*. Sent: Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
    - *one instance of a multi-valued attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute (Current Attribute: the first Name, New Attribute: a third Name); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- <a id="check-1-notify"></a>**Notify**
    - *sent by the client*. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
        - every configuration: server refuses Notify: Operation Not Supported: Operation not supported by this server: Notify
- <a id="check-1-obliterate"></a>**Obliterate**
    - *a Pre-Active key*. Sent: Create; Obliterate; Get Attributes (State), which must not find the object.
        - KMIP 2.0, every transport: not in this version: Obliterate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Obliterate does not exist in KMIP 2.1
- <a id="check-1-obtain-lease"></a>**Obtain Lease**
    - *a key*. Sent: Create; Obtain Lease.
        - every configuration: server refuses Obtain Lease: Operation Not Supported: Operation not supported by this server: ObtainLease
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-1-pkcs11"></a>**PKCS#11**
    - *C_Initialize*. Sent: PKCS#11 (Function 1, C_Initialize).
        - every configuration: server refuses PKCS#11: Permission Denied: PKCS11 requires a configured Crypto Officer
        - noted: the standard way: server refuses PKCS#11: Unknown Enumeration: Unknown enumeration value: "PKCS_11" for OperationEnumeration
- <a id="check-1-ping"></a>**Ping**
    - *plain*. Sent: Ping.
        - KMIP 2.0, every transport: not in this version: Operation Ping does not exist in KMIP 2.0
        - KMIP 2.1, every transport: pass
- <a id="check-1-poll"></a>**Poll**
    - *an unknown Asynchronous Correlation Value*. Sent: Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - every configuration: server refuses Poll: Operation Not Supported: Operation not supported by this server: Poll
- <a id="check-1-process"></a>**Process**
    - *an unknown Asynchronous Correlation Value*. Sent: Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - KMIP 2.0, every transport: not in this version: Operation Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Process: Operation Not Supported: Operation not supported by this server: Process
    - *a pending Create*. Sent: Create (Asynchronous Indicator Mandatory); Process; Poll, whose answer must be that of the Create, and not Operation Pending.
        - KMIP 2.0, every transport: not in this version: Process does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Create (asynchronous): Feature Not Supported: Asynchronous processing is not supported by this server
        - noted: the standard way: server refuses Create (asynchronous): Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 944
- <a id="check-1-put"></a>**Put**
    - *sent by the client*. Sent: Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request.
        - every configuration: server refuses Put: Operation Not Supported: Operation not supported by this server: Put
- <a id="check-1-query"></a>**Query**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Activate, Add Attribute, Modify Attribute, Set Attribute, Delete Attribute, Get Attribute List, Get Attributes, Create, Create Key Pair, Register, Import, Export, Get, Locate, Re-key, Re-key Key Pair, Re-certify, Destroy, Revoke, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Derive Key, Query, Discover Versions, Login, Logout, RNG Retrieve, RNG Seed, Certify, Validate, Log, Check, Create Split Key, Join Split Key
        - noted: object types: Certificate, Symmetric Key, Private Key, Public Key, Secret Data, Split Key, Opaque Object, PGP Key
        - noted: vendor: Some("cosmian")
        - noted: operations: Activate, Add Attribute, Modify Attribute, Set Attribute, Delete Attribute, Get Attribute List, Get Attributes, Create, Create Key Pair, Register, Import, Export, Get, Locate, Re-key, Re-key Key Pair, Re-certify, Destroy, Revoke, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Derive Key, Query, Discover Versions, Login, Logout, Set Constraints, Get Constraints, Ping, RNG Retrieve, RNG Seed, Certify, Validate, Log, Check, Create Split Key, Join Split Key
    - *Query Application Namespaces*: pass. Sent: Query with Query Application Namespaces.
    - *Query Extension List*: pass. Sent: Query with Query Extension List.
    - *Query Extension Map*: pass. Sent: Query with Query Extension Map.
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
- <a id="check-1-query-asynchronous-requests"></a>**Query Asynchronous Requests**
    - *all requests*. Sent: Query Asynchronous Requests with no filter.
        - KMIP 2.0, every transport: not in this version: Operation Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Query Asynchronous Requests: Operation Not Supported: Operation not supported by this server: QueryAsynchronousRequests
    - *a pending Create is listed*. Sent: Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation Value); Poll, whose answer must be that of the Create.
        - KMIP 2.0, every transport: not in this version: Query Asynchronous Requests does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Create (asynchronous): Feature Not Supported: Asynchronous processing is not supported by this server
        - noted: the standard way: server refuses Create (asynchronous): Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 944
- <a id="check-1-rng-retrieve"></a>**RNG Retrieve**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- <a id="check-1-rng-seed"></a>**RNG Seed**
    - *32 bytes*: pass. Sent: RNG Seed (Data: 32 bytes).
        - noted: Data Length in the response: 32
- <a id="check-1-re-provision"></a>**Re-Provision**
    - *never sent*. Sent: nothing.
        - every configuration: not run: it would make the credential of this run invalid
- <a id="check-1-re-certify"></a>**Re-certify**
    - *a certificate the server issued*. Sent: Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get (another certificate with the same subject and public key, or the request's); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Feature Not Supported: Not Supported: Certify: issuing a certificate from a CSR requires an issuer; set a Link of type PrivateKeyLink to the issuer private key (and CertificateLink to the issuer certificate) in the request Attributes
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
        - noted: the subject is in the structure of the vendor
        - noted: subject: [commonName = "\<name\>", countryName = "ES", organizationName = "KMIPKit interoperability"]
- <a id="check-1-re-key"></a>**Re-key**
    - *an Active AES key*. Sent: Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: State of the old key: Deactivated
    - *with an Offset*. Sent: Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, Activation Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
        - noted: State of the new key: Pre-Active
- <a id="check-1-re-key-key-pair"></a>**Re-key Key Pair**
    - *an Active RSA-2048 pair*. Sent: Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old private keys.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- <a id="check-1-recover"></a>**Recover**
    - *a key*. Sent: Create; Archive; Recover; Get.
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-1-register"></a>**Register**
    - *AES-256 symmetric key*. Sent: Register (Symmetric Key, Raw key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *a key of another server, with its dates and an Alternative Name*. Sent: Register (AES-256; Activation Date in the past, Original Creation Date, Alternative Name); Get Attributes; Locate (Alternative Name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-1-revoke"></a>**Revoke**
    - *Cessation of Operation*. Sent: Create; Activate; Revoke (Cessation of Operation); Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 869
    - *Key Compromise with a Compromise Occurrence Date*. Sent: Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- <a id="check-1-set-attribute"></a>**Set Attribute**
    - *replace the value of an attribute*. Sent: Create; Set Attribute (Description) twice; Get Attributes (Description).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 870
- <a id="check-1-set-constraints"></a>**Set Constraints**
    - *a constraint every object of this suite satisfies, then those of before*. Sent: Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; Set Constraints (those of before, none or else empty); Get Constraints.
        - KMIP 2.0, every transport: not in this version: Operation Get Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Constraints: Permission Denied: SetConstraints requires a configured Crypto Officer
- <a id="check-1-set-defaults"></a>**Set Defaults**
    - *a default Cryptographic Length for symmetric keys*. Sent: Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (those of before, or none); Query (Query Defaults Information).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Defaults: Operation Not Supported: Operation not supported by this server: SetDefaults
    - *Query Defaults Information returns them*. Sent: Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (those of before, or none); Query (Query Defaults Information).
        - KMIP 2.0, every transport: not in this version: Operation Set Defaults does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Defaults: Operation Not Supported: Operation not supported by this server: SetDefaults
- <a id="check-1-set-endpoint-role"></a>**Set Endpoint Role**
    - *the client asks to be the server*. Sent: Set Endpoint Role (Server).
        - every configuration: server refuses Set Endpoint Role: Operation Not Supported: Operation not supported by this server: SetEndpointRole
- <a id="check-1-sign"></a>**Sign**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- <a id="check-1-signature-verify"></a>**Signature Verify**
    - *RSA-2048, RSASSA-PSS with SHA-256, signed here*. Sent: Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then altered data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- <a id="check-1-validate"></a>**Validate**
    - *a certificate in the request*. Sent: Validate (Certificate: self-signed, made here, or else one the server issued); Validate of the same with its signature altered (must not be Valid).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Validate: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - noted: Validity Indicator: Valid
        - noted: Validity Indicator: Invalid
    - *a certificate on the server*. Sent: Certify; Validate (Unique Identifier); Get; Register the certificate with its signature altered; Validate (its Unique Identifier; must not be Valid).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Feature Not Supported: Not Supported: Certify: issuing a certificate from a CSR requires an issuer; set a Link of type PrivateKeyLink to the issuer private key (and CertificateLink to the issuer certificate) in the request Attributes
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
        - noted: the subject is in the structure of the vendor
        - noted: Validity Indicator: Valid
        - noted: Validity Indicator: Invalid
### Messages: batches and the Asynchronous Indicator

- <a id="check-2-batch-several-operations-in-one-message"></a>**Batch: several operations in one message**
    - *Create, Create and Query*. Sent: One message with Create (AES-256), Create (AES-128) and Query (Query Operations); then Get of each key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create (1st): Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 946
- <a id="check-2-batch-id-placeholder"></a>**Batch: ID Placeholder**
    - *written as the Unique Identifier Enumeration value ID Placeholder*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 946
    - *by leaving the Unique Identifier out*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 946
- <a id="check-2-batch-error-continuation-option-stop-and-the-default"></a>**Batch Error Continuation Option: Stop (and the default)**
    - *no Batch Error Continuation Option*. Sent: One message with Create, Get of an object that does not exist, and Create; then Get Attributes of the first key and Locate (the Name of the second, which must find nothing).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create (1st): Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 946
        - noted: the request after the failure: no answer (not performed)
    - *Stop*. Sent: One message with Create, Get of an object that does not exist, and Create; then Get Attributes of the first key and Locate (the Name of the second, which must find nothing).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create (1st): Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 1021
        - noted: the request after the failure: no answer (not performed)
- <a id="check-2-batch-error-continuation-option-continue"></a>**Batch Error Continuation Option: Continue**
    - *a failure in the middle*. Sent: One message (Continue) with Create, Get of an object that does not exist, and Create; then Get Attributes of both keys.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: wrong result: Get of an object that does not exist: Err(NotPerformed)
- <a id="check-2-batch-error-continuation-option-undo"></a>**Batch Error Continuation Option: Undo**
    - *a failure after a Create*. Sent: One message (Undo) with Create and Get of an object that does not exist; then Locate (the Name of the key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: wrong result: Get of an object that does not exist: Err(NotPerformed)
        - noted: the Create that was undone: Operation Undone
- <a id="check-2-asynchronous-indicator-prohibited"></a>**Asynchronous Indicator: Prohibited**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, Poll, whose answer must be that of the Create, and Locate (the Name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 945
        - noted: the server's answer: Success
- <a id="check-2-asynchronous-indicator-optional"></a>**Asynchronous Indicator: Optional**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, Poll, whose answer must be that of the Create, and Locate (the Name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 943
        - noted: the server's answer: Success
- <a id="check-2-asynchronous-indicator-mandatory"></a>**Asynchronous Indicator: Mandatory**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, Poll, whose answer must be that of the Create, and Locate (the Name).
        - every configuration: server refuses Create: Feature Not Supported: Asynchronous processing is not supported by this server
        - noted: the server's answer: Operation Failed, Feature Not Supported: Asynchronous processing is not supported by this server
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 944
- <a id="check-2-maximum-response-size"></a>**Maximum Response Size**
    - *on a Query*: pass. Sent: Query (Query Operations) with a Maximum Response Size of 64 bytes, which no answer fits: it must be refused with Response Too Large.
- <a id="check-2-client-correlation-value"></a>**Client Correlation Value**
    - *on a Query*: pass. Sent: Query (Query Operations) with a Client Correlation Value.
- <a id="check-2-message-extension"></a>**Message Extension**
    - *not critical*: pass. Sent: Query (Query Operations) with a Message Extension of an unknown vendor, which is not critical: the server may pass over it.
        - noted: the server passed over the extension
    - *critical*: pass. Sent: Query (Query Operations) with a Message Extension of an unknown vendor, which is critical: the server must refuse the message.
        - noted: the server refused the message: Unknown Message Extension
### Connection: TLS and the network

- <a id="check-3-tls-12"></a>**TLS 1.2**
    - *nothing newer offered*: pass. Sent: Query (Server Information), offering TLS 1.2 at most.
- <a id="check-3-tls-13"></a>**TLS 1.3**
    - *nothing older accepted*: pass. Sent: Query (Server Information), accepting TLS 1.3 only.
- <a id="check-3-tls-13-with-x25519mlkem768"></a>**TLS 1.3 with X25519MLKEM768**
    - *the hybrid post-quantum group alone*: pass. Sent: Query (Server Information), offering TLS 1.3 and the key exchange group X25519MLKEM768 only.
- <a id="check-3-ipv6"></a>**IPv6**
    - *an IPv6 address of the server*. Sent: Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has).
        - every configuration: not run: needs --ipv6-host
### Managed objects

- <a id="check-4-certificate"></a>**Certificate**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- <a id="check-4-certificate-request"></a>**Certificate Request**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : CertificateRequest
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- <a id="check-4-symmetric-key"></a>**Symmetric Key**
    - *Create and Get*. Sent: Create (Symmetric Key, AES-256); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *Register and Get*. Sent: Register (Symmetric Key, Raw); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-4-public-key"></a>**Public Key**
    - *Create Key Pair and Get*. Sent: Create Key Pair (RSA 2048); Get the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
    - *Register and Get*. Sent: Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-4-private-key"></a>**Private Key**
    - *Create Key Pair and Get*. Sent: Create Key Pair (RSA 2048); Get the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
    - *Register and Get*. Sent: Register (Private Key, RSA 2048, PKCS#8); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-4-split-key"></a>**Split Key**
    - *Get a part that Create Split Key made*. Sent: Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part.
        - every configuration: server refuses Get: Sensitive: DENIED
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *Register and Get*. Sent: Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get.
        - every configuration: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : SplitKey
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 680
- <a id="check-4-secret-data"></a>**Secret Data**
    - *Register and Get*. Sent: Register (Secret Data, Password, Raw); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 606
- <a id="check-4-opaque-object"></a>**Opaque Object**
    - *Register and Get*. Sent: Register (Opaque Object, a vendor Opaque Data Type); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: no enumeration names are known for this tag; write "Unknown" in hexadecimal (ResponseMessage/BatchItem/ResponsePayload/OpaqueObject/OpaqueDataType: no enumeration names are known for this tag; write "Unknown" in hexadecimal)
- <a id="check-4-pgp-key"></a>**PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: unknown value "OpenPgpSecretKey" (ResponseMessage/BatchItem/ResponsePayload/PGPKey/KeyBlock/KeyFormatType: unknown value "OpenPgpSecretKey")
        - noted: PGP Key Version 4, key block format 0x88800007
    - *Register a key block made here*. Sent: Register (PGP Key, version 4, an ASCII-armored public key of RFC 4880); Get, which gives the same key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 670
- <a id="check-4-user"></a>**User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
- <a id="check-4-group"></a>**Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
- <a id="check-4-password-credential"></a>**Password Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
- <a id="check-4-device-credential"></a>**Device Credential**
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
- <a id="check-4-one-time-password-credential"></a>**One Time Password Credential**
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
- <a id="check-4-hashed-password-credential"></a>**Hashed Password Credential**
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
### Base objects

- <a id="check-5-attribute"></a>**Attribute**
    - *a vendor attribute, set with Create and read back*. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-5-credential"></a>**Credential**
    - *a ticket that authenticates later requests*. Sent: Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); Create with the Ticket as the only Credential.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 1238
        - noted: the server also does it without a Credential (it knows the client by its TLS certificate, or asks for none): that it reads the ticket is not proved
        - noted: ticket of 32 bytes
    - *Username and Password in the request header*: pass. Sent: Query with a Credential (Username and Password).
    - *Device in the request header*: pass. Sent: Query with a Credential (Device: serial number, password, device, network, machine and media identifiers).
    - *none in the request header*: pass. Sent: Query (Server Information) without a Credential, even if --username gives one.
        - noted: no request of this run has a Credential (no --username)
- <a id="check-5-key-block"></a>**Key Block**
    - *AES-256 symmetric key*. Sent: Register (Symmetric Key, Raw key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-5-key-value"></a>**Key Value**
    - *AES-256 symmetric key*. Sent: Register (Symmetric Key, Raw key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-5-key-wrapping-data"></a>**Key Wrapping Data**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- <a id="check-5-key-wrapping-specification"></a>**Key Wrapping Specification**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- <a id="check-5-server-information"></a>**Server Information**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Activate, Add Attribute, Modify Attribute, Set Attribute, Delete Attribute, Get Attribute List, Get Attributes, Create, Create Key Pair, Register, Import, Export, Get, Locate, Re-key, Re-key Key Pair, Re-certify, Destroy, Revoke, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Derive Key, Query, Discover Versions, Login, Logout, RNG Retrieve, RNG Seed, Certify, Validate, Log, Check, Create Split Key, Join Split Key
        - noted: object types: Certificate, Symmetric Key, Private Key, Public Key, Secret Data, Split Key, Opaque Object, PGP Key
        - noted: vendor: Some("cosmian")
        - noted: operations: Activate, Add Attribute, Modify Attribute, Set Attribute, Delete Attribute, Get Attribute List, Get Attributes, Create, Create Key Pair, Register, Import, Export, Get, Locate, Re-key, Re-key Key Pair, Re-certify, Destroy, Revoke, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, Derive Key, Query, Discover Versions, Login, Logout, Set Constraints, Get Constraints, Ping, RNG Retrieve, RNG Seed, Certify, Validate, Log, Check, Create Split Key, Join Split Key
- <a id="check-5-extension-information"></a>**Extension Information**
    - *returned by Query Extension List*: pass. Sent: Query with Query Extension List.
    - *returned by Query Extension Map*: pass. Sent: Query with Query Extension Map.
- <a id="check-5-data"></a>**Data**
    - *AES-256-GCM, IV from the server*. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-5-data-length"></a>**Data Length**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- <a id="check-5-signature-data"></a>**Signature Data**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 857
- <a id="check-5-mac-data"></a>**MAC Data**
    - *HMAC-SHA256*. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- <a id="check-5-nonce"></a>**Nonce**
    - *IV/Counter/Nonce given by the client*. Sent: Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-5-correlation-value"></a>**Correlation Value**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-5-init-indicator"></a>**Init Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-5-final-indicator"></a>**Final Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash (Init): Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-5-rng-parameters"></a>**RNG Parameters**
    - *returned by Query RNGs*: pass. Sent: Query with Query RNGs.
- <a id="check-5-profile-information"></a>**Profile Information**
    - *returned by Query Profiles*. Sent: Query with Query Profiles.
        - every configuration: not run: the server offers no Profile Information
- <a id="check-5-validation-information"></a>**Validation Information**
    - *returned by Query Validations*. Sent: Query with Query Validations.
        - every configuration: not run: the server offers no Validation Information
- <a id="check-5-capability-information"></a>**Capability Information**
    - *returned by Query Capabilities*. Sent: Query with Query Capabilities.
        - every configuration: not run: the server offers no Capability Information
- <a id="check-5-authenticated-encryption-additional-data"></a>**Authenticated Encryption Additional Data**
    - *AES-GCM with additional data*. Sent: Register (AES-256); Encrypt (AES, GCM, Random IV, Additional Data); open with OpenSSL; Decrypt with the same Additional Data, then with other (must fail).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
        - noted: Decrypt with other additional data: Cryptographic Failure
- <a id="check-5-authenticated-encryption-tag"></a>**Authenticated Encryption Tag**
    - *AES-256-GCM, IV from the server*. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
### Transparent key structures

- <a id="check-6-symmetric-key"></a>**Symmetric Key**
    - *Register in this structure, Get in it and in Raw*. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key Format Type Transparent Symmetric Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *Get a key the server generated*. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-6-dsa-private-key"></a>**DSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
- <a id="check-6-dsa-public-key"></a>**DSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- <a id="check-6-rsa-private-key"></a>**RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
- <a id="check-6-rsa-public-key"></a>**RSA Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- <a id="check-6-dh-private-key"></a>**DH Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Cryptographic Failure: Unsupported key format type: TransparentDHPrivateKey, for a Transparent EC private key
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: KeyAgreement (should start with 0x) at line 1 column 679
- <a id="check-6-dh-public-key"></a>**DH Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Cryptographic Failure: Unsupported key format type: TransparentDHPublicKey, for transforming a PublicKey to openssl
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: KeyAgreement (should start with 0x) at line 1 column 678
- <a id="check-6-ec-private-key"></a>**EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 670
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 970
- <a id="check-6-ec-public-key"></a>**EC Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 970
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 671
### Key format types

- <a id="check-7-symmetric-key-raw"></a>**Symmetric Key: Raw**
    - *the default format of Get*. Sent: Create (AES-256); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *Get and Export asking for the format*. Sent: Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-7-symmetric-key-transparent-symmetric-key"></a>**Symmetric Key: Transparent Symmetric Key**
    - *Register in this structure, Get in it and in Raw*. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key Format Type Transparent Symmetric Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *Get a key the server generated*. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-7-symmetric-key-opaque"></a>**Symmetric Key: Opaque**
    - *Get asking for the format*. Sent: Create (AES-256); Get (Key Format Type Opaque).
        - every configuration: server refuses Get: Key Format Type Not Supported: export: unsupported requested Key Format Type for a symmetric key: Some(Opaque)
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-7-secret-data-raw"></a>**Secret Data: Raw**
    - *the default format of Get*. Sent: Register (Secret Data, Raw); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- <a id="check-7-secret-data-opaque"></a>**Secret Data: Opaque**
    - *Register in the format and Get*: pass. Sent: Register (Secret Data, Opaque key block); Get.
        - noted: returned as Opaque
- <a id="check-7-rsa-private-key-pkcs1"></a>**RSA Private Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA private key, PKCS#8); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#1); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
- <a id="check-7-rsa-private-key-pkcs8"></a>**RSA Private Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
- <a id="check-7-rsa-private-key-transparent-rsa-private-key"></a>**RSA Private Key: Transparent RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type Transparent RSA Private Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-7-rsa-public-key-pkcs1"></a>**RSA Public Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#1); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA public key, PKCS#1 RSAPublicKey); Get (X.509).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- <a id="check-7-rsa-public-key-pkcs8"></a>**RSA Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- <a id="check-7-rsa-public-key-transparent-rsa-public-key"></a>**RSA Public Key: Transparent RSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent RSA Public Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-7-rsa-public-key-x509"></a>**RSA Public Key: X.509**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- <a id="check-7-ec-private-key-transparent-ec-private-key"></a>**EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 670
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type Transparent EC Private Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- <a id="check-7-ec-private-key-pkcs8"></a>**EC Private Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, PKCS#8); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 670
- <a id="check-7-ec-private-key-ecprivatekey"></a>**EC Private Key: ECPrivateKey**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type ECPrivateKey); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 670
- <a id="check-7-ec-public-key-transparent-ec-public-key"></a>**EC Public Key: Transparent EC Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 671
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent EC Public Key); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- <a id="check-7-ec-public-key-pkcs8"></a>**EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 671
- <a id="check-7-ec-public-key-x509"></a>**EC Public Key: X.509**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (the same).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 671
- <a id="check-7-dsa-private-key-transparent-dsa-private-key"></a>**DSA Private Key: Transparent DSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 672
- <a id="check-7-dsa-public-key-transparent-dsa-public-key"></a>**DSA Public Key: Transparent DSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 673
- <a id="check-7-certificate-x509"></a>**Certificate: X.509**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *Signature Verify with a registered certificate*. Sent: Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier (valid, then altered data).
        - every configuration: server refuses Signature Verify: Invalid Object Type: SignatureVerify: key \<id\> is not usable for this operation: Invalid_Object_Type
        - noted: the standard way: server refuses Signature Verify: Invalid Object Type: SignatureVerify: key \<id\> is not usable for this operation: Invalid_Object_Type
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify (should start with 0x) at line 1 column 547
- <a id="check-7-certificate-request-pkcs10"></a>**Certificate Request: PKCS#10**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Feature Not Supported: Not Supported: Register is not yet supported for objects of type : CertificateRequest
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- <a id="check-7-private-key-pkcs12"></a>**Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link); Get of the certificate it links to, which must be the one of the archive.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
        - noted: links of the private key: [Link(Link { link_type: Pkcs12CertificateLink, linked_object: Id("\<name\>") }), Link(Link { link_type: PublicKeyLink, linked_object: Id("\<name\>_pk") })]
- <a id="check-7-ml-kem-private-key-seed-private-key"></a>**ML-KEM Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: Seed Private Key).
        - KMIP 2.0, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.1
    - *registered*. Sent: Register (a private key of ML-KEM-768, Seed Private Key); Get (the same); if it does not leave the server, Encapsulate with its public key and Decapsulate with it.
        - KMIP 2.0, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.1
- <a id="check-7-ml-kem-private-key-pkcs8"></a>**ML-KEM Private Key: PKCS#8**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: PKCS#8).
        - KMIP 2.0, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.1
    - *registered*. Sent: Register (a private key of ML-KEM-768, PKCS#8); Get (the same); if it does not leave the server, Encapsulate with its public key and Decapsulate with it.
        - KMIP 2.0, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.1
- <a id="check-7-ml-kem-public-key-x509"></a>**ML-KEM Public Key: X.509**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the public key (Key Format Type: X.509).
        - KMIP 2.0, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.1
    - *registered*. Sent: Register (a public key of ML-KEM-768, X.509); Get (the same).
        - KMIP 2.0, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.1
- <a id="check-7-ml-dsa-private-key-seed-private-key"></a>**ML-DSA Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-DSA-65); Get the private key (Key Format Type: Seed Private Key).
        - KMIP 2.0, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.1
    - *registered*. Sent: Register (a private key of ML-DSA-65, Seed Private Key); Get (the same); if it does not leave the server, Sign with it and Signature Verify with its public key.
        - KMIP 2.0, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.1
- <a id="check-7-ml-dsa-private-key-pkcs8"></a>**ML-DSA Private Key: PKCS#8**
    - *generated by the server*. Sent: Create Key Pair (ML-DSA-65); Get the private key (Key Format Type: PKCS#8).
        - KMIP 2.0, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.1
    - *registered*. Sent: Register (a private key of ML-DSA-65, PKCS#8); Get (the same); if it does not leave the server, Sign with it and Signature Verify with its public key.
        - KMIP 2.0, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.1
- <a id="check-7-ml-dsa-public-key-x509"></a>**ML-DSA Public Key: X.509**
    - *generated by the server*. Sent: Create Key Pair (ML-DSA-65); Get the public key (Key Format Type: X.509).
        - KMIP 2.0, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.1
    - *registered*. Sent: Register (a public key of ML-DSA-65, X.509); Get (the same).
        - KMIP 2.0, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.1
- <a id="check-7-key-compression-type-ec-public-key-type-uncompressed"></a>**Key Compression Type: EC Public Key Type Uncompressed**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- <a id="check-7-key-compression-type-ec-public-key-type-x962-compressed-prime"></a>**Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
        - every configuration: server refuses Get: Key Compression Type Not Supported: Key Compression Type is not supported
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
### Algorithms: symmetric key generation (Create)

- <a id="check-8-aes-128"></a>**AES-128**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-8-aes-192"></a>**AES-192**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 192); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-8-aes-256"></a>**AES-256**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-8-aes-512-for-xts"></a>**AES-512 (for XTS)**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-8-chacha20-256"></a>**ChaCha20-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 687
- <a id="check-8-chacha20-poly1305-256"></a>**ChaCha20-Poly1305-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 695
- <a id="check-8-hmac-sha1"></a>**HMAC-SHA1**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 694
- <a id="check-8-hmac-sha224"></a>**HMAC-SHA224**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA224, 224); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- <a id="check-8-hmac-sha256"></a>**HMAC-SHA256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- <a id="check-8-hmac-sha384"></a>**HMAC-SHA384**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA384, 384); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- <a id="check-8-hmac-sha512"></a>**HMAC-SHA512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- <a id="check-8-hmac-sha3-256"></a>**HMAC-SHA3-256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- <a id="check-8-hmac-sha3-512"></a>**HMAC-SHA3-512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- <a id="check-8-3des-168"></a>**3DES-168**
    - *Create and Get*. Sent: Create (Symmetric Key, 3DES, 168); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: unknown value "THREE_DES" (ResponseMessage/BatchItem/ResponsePayload/SymmetricKey/KeyBlock/KeyValue/Attributes/CryptographicAlgorithm: unknown value "THREE_DES")
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 683
- <a id="check-8-camellia-256"></a>**Camellia-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Camellia, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: Camellia is not supported
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 687
- <a id="check-8-aria-256"></a>**ARIA-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ARIA, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: ARIA is not supported
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 683
- <a id="check-8-sm4-128"></a>**SM4-128**
    - *Create and Get*. Sent: Create (Symmetric Key, SM4, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: SM4 is not supported
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-8-twofish-256"></a>**Twofish-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Twofish, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Feature Not Supported: Not Supported: the creation of secret key for algorithm: Twofish is not supported
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 686
- <a id="check-8-secret-data-create"></a>**Secret Data (Create)**
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 606
### Algorithms: key pairs (Create Key Pair)

- <a id="check-9-rsa-1024"></a>**RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
- <a id="check-9-rsa-2048"></a>**RSA-2048**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
- <a id="check-9-rsa-3072"></a>**RSA-3072**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 3072); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
- <a id="check-9-rsa-4096"></a>**RSA-4096**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 4096); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
- <a id="check-9-ec-p-192"></a>**EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 970
- <a id="check-9-ec-p-224"></a>**EC P-224**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 970
- <a id="check-9-ec-p-256"></a>**EC P-256**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 970
    - *ECDSA*. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 973
    - *ECDH*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 972
    - *EC, the curve implied by the length*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: wrong result: the public key is Id(1034) on None
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 856
- <a id="check-9-ec-p-384"></a>**EC P-384**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 970
- <a id="check-9-ec-p-521"></a>**EC P-521**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 970
- <a id="check-9-ec-secp256k1"></a>**EC secp256k1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 974
- <a id="check-9-ec-brainpoolp256r1"></a>**EC brainpoolP256r1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve BRAINPOOLP256R1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Not Supported: Generation of Key Pair for curve: BRAINPOOLP256R1, is not supported
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 980
- <a id="check-9-x25519"></a>**X25519**
    - *ECDH with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 980
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 978
- <a id="check-9-x448"></a>**X448**
    - *ECDH with CURVE448*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 978
- <a id="check-9-ed25519"></a>**Ed25519**
    - *Cryptographic Algorithm Ed25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 861
    - *Cryptographic Algorithm Ed25519 with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 980
- <a id="check-9-ed448"></a>**Ed448**
    - *Cryptographic Algorithm Ed448*. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 859
- <a id="check-9-dsa-2048"></a>**DSA-2048**
    - *DSA*. Sent: Create Key Pair (Cryptographic Algorithm DSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Not Supported: The creation of a keypair for algorithm: DSA is not supported
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
- <a id="check-9-dh-2048"></a>**DH-2048**
    - *DH*. Sent: Create Key Pair (Cryptographic Algorithm DH, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Not Supported: The creation of a keypair for algorithm: DH is not supported
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: KeyAgreement (should start with 0x) at line 1 column 865
- <a id="check-9-ml-kem-512"></a>**ML-KEM-512**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-512); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-512 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-512 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x00000039); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt\|UnwrapKey (should start with 0x) at line 1 column 818
- <a id="check-9-ml-kem-768"></a>**ML-KEM-768**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt\|UnwrapKey (should start with 0x) at line 1 column 818
- <a id="check-9-ml-kem-1024"></a>**ML-KEM-1024**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-1024); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-1024 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-1024 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003B); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt\|UnwrapKey (should start with 0x) at line 1 column 818
- <a id="check-9-ml-dsa-44"></a>**ML-DSA-44**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-44); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-44 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-44 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003C); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 805
- <a id="check-9-ml-dsa-65"></a>**ML-DSA-65**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 805
- <a id="check-9-ml-dsa-87"></a>**ML-DSA-87**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-87); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-87 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-87 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003E); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 805
- <a id="check-9-slh-dsa-sha2-128s"></a>**SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 805
### Algorithms and modes: Encrypt and Decrypt

- <a id="check-10-aes-gcm"></a>**AES-GCM**
    - *AES-128*. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-192*. Sent: Register (AES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-256, without Tag Length*. Sent: Register (AES key of 256 bits); Activate; Encrypt (AES, GCM, IV/Counter/Nonce, Tag Length 16), which must work; Encrypt (another IV/Counter/Nonce, no Tag Length): it is refused, or the ciphertext and the tag are those OpenSSL computes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
        - noted: the server takes it, with a tag of 16 bytes
- <a id="check-10-aes-cbc-pkcs5-padding"></a>**AES-CBC (PKCS#5 padding)**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-128*. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-256, no Padding Method: the server pads (the standard gives no default)*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-10-aes-cbc-no-padding"></a>**AES-CBC (no padding)**
    - *AES-256, Padding Method None*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method None, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-10-aes-ecb"></a>**AES-ECB**
    - *AES-256, Padding Method None*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method None, IV/Counter/Nonce of 0 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *AES-256, PKCS5*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method PKCS5, IV/Counter/Nonce of 0 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-10-aes-ctr"></a>**AES-CTR**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CTR, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: CTR
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-10-aes-cfb"></a>**AES-CFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: CFB
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-10-aes-ofb"></a>**AES-OFB**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode OFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: OFB
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-10-aes-ccm"></a>**AES-CCM**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: AES is not supported with mode: CCM
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-10-aes-xts"></a>**AES-XTS**
    - *a 512-bit key*. Sent: Register (AES key of 512 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
    - *a 256-bit key*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-10-aes-key-wrap-rfc-3394-as-a-mode-of-encrypt"></a>**AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-10-aes-key-wrap-with-padding-rfc-5649-as-a-mode-of-encrypt"></a>**AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-10-chacha20-poly1305"></a>**ChaCha20-Poly1305**
    - *a ChaCha20-Poly1305 key*. Sent: Register (ChaCha20Poly1305 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 697
    - *a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 689
- <a id="check-10-chacha20"></a>**ChaCha20**
    - *a 12-byte nonce (RFC 8439)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Invalid Request: Encrypt: invalid IV/nonce length: expected 8 bytes for Chacha20, got 12
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 689
    - *an 8-byte nonce (the original ChaCha20)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 689
- <a id="check-10-3des-cbc"></a>**3DES-CBC**
    - *a 192-bit key, PKCS5*. Sent: Register (3DES key of 168 bits); Activate; Encrypt (Cryptographic Algorithm 3DES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: unsupported cryptographic algorithm: THREE_DES for a symmetric key
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 685
- <a id="check-10-rsa-oaep"></a>**RSA-OAEP**
    - *Hashing Algorithm SHA-1*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Hashing Algorithm SHA-256*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Hashing Algorithm SHA-384*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Hashing Algorithm SHA-512*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *SHA-256, without Mask Generator Hashing Algorithm*. Sent: The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
        - noted: without a Mask Generator Hashing Algorithm this server takes SHA-256
- <a id="check-10-rsa-pkcs1-v15"></a>**RSA PKCS#1 v1.5**
    - *Padding Method PKCS1 v1.5*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
### Algorithms: Sign and Signature Verify

- <a id="check-11-rsassa-pss-sha-256"></a>**RSASSA-PSS, SHA-256**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *without Mask Generator Hashing Algorithm*. Sent: The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
        - noted: without a Mask Generator Hashing Algorithm this server takes SHA-256
- <a id="check-11-rsassa-pss-sha-384"></a>**RSASSA-PSS, SHA-384**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-11-rsassa-pss-sha-512"></a>**RSASSA-PSS, SHA-512**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-11-rsa-pkcs1-v15-sha-1"></a>**RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-1 signature
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-11-rsa-pkcs1-v15-sha-256"></a>**RSA PKCS#1 v1.5, SHA-256**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-256 signature
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Digital Signature Algorithm SHA-256 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-11-rsa-pkcs1-v15-sha-384"></a>**RSA PKCS#1 v1.5, SHA-384**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-384 signature
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Digital Signature Algorithm SHA-384 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-11-rsa-pkcs1-v15-sha-512"></a>**RSA PKCS#1 v1.5, SHA-512**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSASSA-PSS with SHA-512 signature
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
    - *Digital Signature Algorithm SHA-512 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-11-ecdsa-p-256-sha-256"></a>**ECDSA P-256, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Digital Signature Algorithm ECDSA with SHA256*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *no Cryptographic Parameters*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- <a id="check-11-ecdsa-p-384-sha-384"></a>**ECDSA P-384, SHA-384**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid ECDSA with SHA-256 signature
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Digital Signature Algorithm ECDSA with SHA384*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- <a id="check-11-ecdsa-p-521-sha-512"></a>**ECDSA P-521, SHA-512**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid ECDSA with SHA-256 signature
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
    - *Digital Signature Algorithm ECDSA with SHA512*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- <a id="check-11-ecdsa-secp256k1-sha-256"></a>**ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- <a id="check-11-ed25519"></a>**Ed25519**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 861
        - noted: a signature of 64 bytes
- <a id="check-11-ed448"></a>**Ed448**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 859
        - noted: a signature of 114 bytes
- <a id="check-11-digested-data-rsassa-pss-sha-256"></a>**Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-11-digested-data-rsa-pkcs1-v15-sha-256"></a>**Digested Data (RSA PKCS#1 v1.5, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-11-digested-data-ecdsa-p-256-sha-256"></a>**Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 688
- <a id="check-11-ml-dsa-65"></a>**ML-DSA-65**
    - *by name*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 805
        - noted: a signature of 3309 bytes
    - *with a Context String*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context String (valid), then with another.
        - KMIP 2.0, every transport: not in this version: Context String does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Context String does not exist in KMIP 2.1
- <a id="check-11-slh-dsa-sha2-128s"></a>**SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (SLH-DSA-SHA2-128s); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.1
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (SLH-DSA-SHA2-128s); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 805
        - noted: a signature of 7856 bytes
### Algorithms: MAC and MAC Verify

- <a id="check-12-hmac-md5"></a>**HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Bad Cryptographic Parameters: MAC: HMACMD5 is not an HMAC algorithm
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 695
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: Invalid Request: Cryptographic parameters are required or inferable from key's cryptographic algorithm or attributes
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 695
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Feature Not Supported: Not Supported: Unsupported hashing algorithm: MD5
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 695
- <a id="check-12-hmac-sha1"></a>**HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 696
- <a id="check-12-hmac-sha224"></a>**HMAC-SHA224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- <a id="check-12-hmac-sha256"></a>**HMAC-SHA256**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- <a id="check-12-hmac-sha384"></a>**HMAC-SHA384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- <a id="check-12-hmac-sha512"></a>**HMAC-SHA512**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
- <a id="check-12-hmac-sha3-224"></a>**HMAC-SHA3-224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
- <a id="check-12-hmac-sha3-256"></a>**HMAC-SHA3-256**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
- <a id="check-12-hmac-sha3-384"></a>**HMAC-SHA3-384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
- <a id="check-12-hmac-sha3-512"></a>**HMAC-SHA3-512**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 700
- <a id="check-12-aes-cmac"></a>**AES-CMAC**
    - *AES-128*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 690
    - *AES-192*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 690
    - *AES-256*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 690
### Algorithms: Hash

- <a id="check-13-md5"></a>**MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: MD5
- <a id="check-13-sha-1"></a>**SHA-1**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA1
        - noted: the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_1" for HashingAlgorithm
- <a id="check-13-sha-224"></a>**SHA-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_224" for HashingAlgorithm
- <a id="check-13-sha-256"></a>**SHA-256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_256" for HashingAlgorithm
- <a id="check-13-sha-384"></a>**SHA-384**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_384" for HashingAlgorithm
- <a id="check-13-sha-512"></a>**SHA-512**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512" for HashingAlgorithm
- <a id="check-13-sha-512224"></a>**SHA-512/224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA512224
        - noted: the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512_224" for HashingAlgorithm
- <a id="check-13-sha-512256"></a>**SHA-512/256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: SHA512256
        - noted: the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA_512_256" for HashingAlgorithm
- <a id="check-13-sha3-224"></a>**SHA3-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_224" for HashingAlgorithm
- <a id="check-13-sha3-256"></a>**SHA3-256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_256" for HashingAlgorithm
- <a id="check-13-sha3-384"></a>**SHA3-384**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_384" for HashingAlgorithm
- <a id="check-13-sha3-512"></a>**SHA3-512**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "SHA3_512" for HashingAlgorithm
- <a id="check-13-ripemd-160"></a>**RIPEMD-160**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Not Supported: Unsupported hashing algorithm: RIPEMD160
        - noted: the standard way: server refuses Hash: Unknown Enumeration: Unknown enumeration value: "RIPEMD_160" for HashingAlgorithm
### Algorithms: Derive Key

- <a id="check-14-pbkdf2-sha-1"></a>**PBKDF2, SHA-1**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- <a id="check-14-pbkdf2-sha-256"></a>**PBKDF2, SHA-256**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- <a id="check-14-pbkdf2-sha-512"></a>**PBKDF2, SHA-512**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: DeriveKey (should start with 0x) at line 1 column 549
- <a id="check-14-hkdf-sha-256"></a>**HKDF, SHA-256**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- <a id="check-14-hkdf-sha-512"></a>**HKDF, SHA-512**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- <a id="check-14-hash-sha-256"></a>**HASH, SHA-256**
    - *the hash of the base key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the first 16 bytes of SHA-256 of the key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- <a id="check-14-hmac-sha-256"></a>**HMAC, SHA-256**
    - *HMAC of the Derivation Data under the base key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- <a id="check-14-encrypt"></a>**ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: ENCRYPT
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- <a id="check-14-nist-800-108-c"></a>**NIST 800-108-C**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108C
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- <a id="check-14-nist-800-108-f"></a>**NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108F
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- <a id="check-14-nist-800-108-dpi"></a>**NIST 800-108-DPI**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Feature Not Supported: DeriveKey: Unsupported derivation method: NIST800_108DPI
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
- <a id="check-14-asymmetric-key"></a>**Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare; the same from the first side with a third pair, which must give another key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: DeriveKey\|KeyAgreement (should start with 0x) at line 1 column 995
- <a id="check-14-aws-signature-version-4"></a>**AWS Signature Version 4**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, SHA-256, Derivation Data: a date, a region and a service; AES-128); Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Derive Key: Invalid Message: Failed to parse RequestMessage: duplicate field \`DerivationData\`
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Derive Key: Invalid Message: duplicate field \`DerivationData\`
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|DeriveKey (should start with 0x) at line 1 column 694
### Algorithms: key wrapping (Get, Export, Register, Import)

- <a id="check-15-aes-key-wrap-rfc-3394"></a>**AES Key Wrap (RFC 3394)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- <a id="check-15-aes-key-wrap-with-padding-rfc-5649"></a>**AES Key Wrap with Padding (RFC 5649)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- <a id="check-15-aes-gcm"></a>**AES-GCM**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: no IV/Counter/Nonce in Key Wrapping Data: nobody can unwrap it
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: no IV/Counter/Nonce in Key Wrapping Data: nobody can unwrap it
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: server refuses Get (Not Wrapped): Cryptographic Failure: CRYPTO: error: Error: OpenSSL error. Details: ErrorStack([])
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: server refuses Import: Cryptographic Failure: CRYPTO: error: Error: OpenSSL error. Details: ErrorStack([])
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- <a id="check-15-rsa-oaep"></a>**RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify\|Encrypt\|WrapKey (should start with 0x) at line 1 column 689
    - *Get wrapped (SHA-1); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify\|Encrypt\|WrapKey (should start with 0x) at line 1 column 689
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-15-rsa-pkcs1-v15"></a>**RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify\|Encrypt\|WrapKey (should start with 0x) at line 1 column 689
- <a id="check-15-wrapped-for-a-cloud-rsa-oaep-then-rfc-5649"></a>**Wrapped for a cloud (RSA-OAEP, then RFC 5649)**
    - *a private key, PKCS#8; unwrap with OpenSSL*. Sent: Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES Key Wrap with Padding); unwrap both with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-15-encoding-option-ttlv-encoding"></a>**Encoding Option: TTLV Encoding**
    - *Get wrapped, Encoding Option TTLV Encoding*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
        - noted: the unwrapped data is a TTLV-encoded Key Value
    - *Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
        - noted: Encoding Option in the response: Some(TtlvEncoding)
        - noted: the unwrapped data is a TTLV-encoded Key Value
- <a id="check-15-wrapping-method-macsign"></a>**Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information, No Encoding); compare the key and the MAC with OpenSSL.
        - every configuration: server refuses Get: General Failure: Unexpected server error: unable to wrap key: wrapping key uid is missing
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 698
### Attributes

- <a id="check-16-activation-date"></a>**Activation Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 761
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ActivationDate(4102444800)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *set by the server: Activation Date after Create (AES-256); Activate*. Sent: Create (AES-256); Activate; Get Attributes (Activation Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: ActivationDate(1798644089)
        - noted: the server's value: ActivationDate(1798644132)
        - noted: the server's value: ActivationDate(1798644168)
        - noted: the server's value: ActivationDate(1798644213)
        - noted: the server's value: ActivationDate(1798644271)
        - noted: the server's value: ActivationDate(1798644323)
    - *a date in the past at Create makes the key Active*. Sent: Create (AES-256, Activation Date in the past); Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 761
- <a id="check-16-alternative-name"></a>**Alternative Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 892
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-always-sensitive"></a>**Always Sensitive**
    - *set by the server: Always Sensitive after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Always Sensitive).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: AlwaysSensitive(false)
    - *true for a key created sensitive*. Sent: Create (AES-256, Sensitive true); Get Attributes (Always Sensitive).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 732
- <a id="check-16-application-specific-information"></a>**Application Specific Information**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 883
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-archive-date"></a>**Archive Date**
    - *set by the server: Archive Date after Archive*. Sent: Create (AES-256); Archive; Get Attributes (Archive Date).
        - every configuration: server refuses Archive: Operation Not Supported: Operation not supported by this server: Archive
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-certificate-attributes"></a>**Certificate Attributes**
    - *set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Subject CN).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Issuer CN).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
    - *set by the server: Certificate Subject CN after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Subject CN).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the subject is in the structure of the vendor
        - noted: the standard way: server refuses Certify a certificate request: Feature Not Supported: Not Supported: Certify: issuing a certificate from a CSR requires an issuer; set a Link of type PrivateKeyLink to the issuer private key (and CertificateLink to the issuer certificate) in the request Attributes
        - noted: the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
- <a id="check-16-certificate-length"></a>**Certificate Length**
    - *set by the server: Certificate Length after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - noted: the server's value: CertificateLength(810)
    - *set by the server: Certificate Length after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Feature Not Supported: Not Supported: Certify: issuing a certificate from a CSR requires an issuer; set a Link of type PrivateKeyLink to the issuer private key (and CertificateLink to the issuer certificate) in the request Attributes
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
        - noted: the subject is in the structure of the vendor
        - noted: the server's value: CertificateLength(841)
- <a id="check-16-certificate-type"></a>**Certificate Type**
    - *set by the server: Certificate Type after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Feature Not Supported: Not Supported: Certify: issuing a certificate from a CSR requires an issuer; set a Link of type PrivateKeyLink to the issuer private key (and CertificateLink to the issuer certificate) in the request Attributes
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
        - noted: the subject is in the structure of the vendor
        - noted: the server's value: CertificateType(X509)
    - *set by the server: Certificate Type after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
        - noted: the server's value: CertificateType(X509)
- <a id="check-16-certify-counter"></a>**Certify Counter**
    - *0 for a key never used*. Sent: Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the public key.
        - KMIP 2.0, every transport: not in this version: Certify Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Certify Counter does not exist in KMIP 2.1
- <a id="check-16-comment"></a>**Comment**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 759
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Comment("a comment by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-compromise-date"></a>**Compromise Date**
    - *set by the server: Compromise Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: CompromiseDate(1798644090)
        - noted: the server's value: CompromiseDate(1798644133)
        - noted: the server's value: CompromiseDate(1798644169)
        - noted: the server's value: CompromiseDate(1798644214)
        - noted: the server's value: CompromiseDate(1798644272)
        - noted: the server's value: CompromiseDate(1798644324)
- <a id="check-16-compromise-occurrence-date"></a>**Compromise Occurrence Date**
    - *set by the server: Compromise Occurrence Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Occurrence Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: CompromiseOccurrenceDate(1700000000)
- <a id="check-16-contact-information"></a>**Contact Information**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 769
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ContactInformation("kmipkit-interop@example.com")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-credential-link"></a>**Credential Link**
    - *set by the client when a user is created*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Credential Link).
        - KMIP 2.0, every transport: not in this version: Credential Link does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Credential Link does not exist in KMIP 2.1
- <a id="check-16-cryptographic-algorithm"></a>**Cryptographic Algorithm**
    - *set by the server: Cryptographic Algorithm after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Cryptographic Algorithm).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: CryptographicAlgorithm(Aes)
- <a id="check-16-cryptographic-domain-parameters"></a>**Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 970
        - noted: the server's value: CryptographicDomainParameters(CryptographicDomainParameters { qlength: Some(256), recommended_curve: Some(P256) })
- <a id="check-16-cryptographic-length"></a>**Cryptographic Length**
    - *set by the server: Cryptographic Length after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Cryptographic Length).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: CryptographicLength(256)
- <a id="check-16-cryptographic-parameters"></a>**Cryptographic Parameters**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 848
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-cryptographic-usage-mask"></a>**Cryptographic Usage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|WrapKey (should start with 0x) at line 1 column 682
- <a id="check-16-deactivation-date"></a>**Deactivation Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 763
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (DeactivationDate(4102531200)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Deactivation Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: DeactivationDate(1798644090)
        - noted: the server's value: DeactivationDate(1798644133)
        - noted: the server's value: DeactivationDate(1798644169)
        - noted: the server's value: DeactivationDate(1798644214)
        - noted: the server's value: DeactivationDate(1798644272)
        - noted: the server's value: DeactivationDate(1798644324)
- <a id="check-16-deactivation-reason"></a>**Deactivation Reason**
    - *set by the server: the one Deactivate gave*. Sent: Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason).
        - KMIP 2.0, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.1
- <a id="check-16-decrypt-counter"></a>**Decrypt Counter**
    - *0 for a key never used*. Sent: Create (AES-256); Get Attributes (Decrypt Counter).
        - KMIP 2.0, every transport: not in this version: Decrypt Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decrypt Counter does not exist in KMIP 2.1
- <a id="check-16-description"></a>**Description**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 767
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Description("a description by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-destroy-date"></a>**Destroy Date**
    - *set by the server: Destroy Date after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Destroy Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: DestroyDate(1798644090)
        - noted: the server's value: DestroyDate(1798644133)
        - noted: the server's value: DestroyDate(1798644169)
        - noted: the server's value: DestroyDate(1798644214)
        - noted: the server's value: DestroyDate(1798644272)
        - noted: the server's value: DestroyDate(1798644324)
- <a id="check-16-digest"></a>**Digest**
    - *set by the server: Digest after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Digest).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([22, 8, 196, 190, 206, 47, 246, 87, 66, 100, 169, 226, 174, 122, 214, 186, 5, 74, 209, 145, 80, 208, 160, 147, 112, 28, 88, 23, 244, 5, 49, 5]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([237, 239, 236, 69, 224, 35, 87, 109, 73, 172, 65, 47, 44, 202, 146, 4, 124, 133, 117, 61, 116, 212, 243, 202, 37, 76, 115, 165, 231, 24, 106, 22]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([205, 200, 208, 95, 68, 71, 78, 24, 121, 92, 16, 27, 63, 126, 48, 180, 5, 74, 191, 35, 86, 4, 14, 57, 166, 27, 66, 37, 51, 50, 49, 177]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([167, 168, 190, 165, 229, 190, 194, 241, 114, 37, 215, 65, 169, 36, 136, 127, 69, 32, 83, 51, 47, 204, 204, 30, 85, 146, 158, 109, 247, 60, 197, 138]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([222, 61, 4, 239, 9, 79, 214, 194, 159, 127, 97, 152, 106, 39, 206, 78, 29, 167, 185, 166, 238, 216, 205, 158, 8, 166, 112, 113, 194, 148, 230, 1]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([72, 186, 238, 124, 183, 29, 48, 207, 148, 56, 38, 188, 39, 104, 175, 236, 96, 209, 202, 189, 122, 154, 255, 193, 107, 46, 9, 47, 174, 96, 247, 156]), key_format_type: Some(Raw) })
- <a id="check-16-digest-of-the-key-material"></a>**Digest: of the Key Material**
    - *AES-256*. Sent: Create; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: wrong result: the Digest is not the SHA-256 of the Key Material in Raw, and says that it is of Raw
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *RSA-2048, the private key*. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: wrong result: the Digest is not the SHA-256 of the Key Material in PKCS#1, and says that it is of PKCS#1
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
    - *RSA-2048, the public key*. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: wrong result: the Digest is not the SHA-256 of the Key Material in PKCS#1, and says that it is of PKCS#1
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
    - *EC P-256, the private key*. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 970
    - *EC P-256, the public key*. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: wrong result: the Digest is not the SHA-256 of the Key Material in Transparent EC Public Key, and says that it is of Transparent EC Public Key
        - noted: the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 970
- <a id="check-16-digital-signature-algorithm"></a>**Digital Signature Algorithm**
    - *set by the server: Digital Signature Algorithm after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Digital Signature Algorithm).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the subject is in the structure of the vendor
        - noted: the standard way: server refuses Certify a certificate request: Feature Not Supported: Not Supported: Certify: issuing a certificate from a CSR requires an issuer; set a Link of type PrivateKeyLink to the issuer private key (and CertificateLink to the issuer certificate) in the request Attributes
        - noted: the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
    - *set by the server: Digital Signature Algorithm after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Digital Signature Algorithm).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- <a id="check-16-encrypt-counter"></a>**Encrypt Counter**
    - *goes up with each Encrypt*. Sent: Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes (Encrypt Counter) before and after each: 0, 1, 2.
        - KMIP 2.0, every transport: not in this version: Encrypt Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encrypt Counter does not exist in KMIP 2.1
- <a id="check-16-extractable"></a>**Extractable**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Extractable(false)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 735
    - *set by the server: Extractable after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Extractable).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: Extractable(true)
    - *a key that is not extractable is not returned*. Sent: Create (AES-256, Extractable false); Create (AES-256); Get of the second, which must work; Get of the first, which must fail.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 735
        - noted: Get is refused with Not Extractable
- <a id="check-16-fresh"></a>**Fresh**
    - *set by the server: Fresh after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Fresh).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: Fresh(true)
    - *false once the key has been returned*. Sent: Create (AES-256); Get; Get Attributes (Fresh).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-group-link"></a>**Group Link**
    - *set by the client when a key is created*. Sent: Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link).
        - KMIP 2.0, every transport: not in this version: Group Link does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Group Link does not exist in KMIP 2.1
- <a id="check-16-initial-date"></a>**Initial Date**
    - *set by the server: Initial Date after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Initial Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: InitialDate(1798644090)
        - noted: the server's value: InitialDate(1798644133)
        - noted: the server's value: InitialDate(1798644169)
        - noted: the server's value: InitialDate(1798644214)
        - noted: the server's value: InitialDate(1798644272)
        - noted: the server's value: InitialDate(1798644325)
- <a id="check-16-key-format-type"></a>**Key Format Type**
    - *set by the server: Key Format Type after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Key Format Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: KeyFormatType(Raw)
- <a id="check-16-key-value-location"></a>**Key Value Location**
    - *set by the server: Key Value Location after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Location).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
        - noted: the server's value: KeyValueLocation(KeyValueLocation { value: "kmipkit-interop-elsewhere", location_type: UninterpretedTextString })
- <a id="check-16-key-value-present"></a>**Key Value Present**
    - *set by the server: Key Value Present after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Present).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
        - noted: the server's value: KeyValuePresent(false)
- <a id="check-16-last-change-date"></a>**Last Change Date**
    - *set by the server: Last Change Date after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Last Change Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: LastChangeDate(1798644090)
        - noted: the server's value: LastChangeDate(1798644133)
        - noted: the server's value: LastChangeDate(1798644169)
        - noted: the server's value: LastChangeDate(1798644214)
        - noted: the server's value: LastChangeDate(1798644272)
        - noted: the server's value: LastChangeDate(1798644325)
- <a id="check-16-lease-time"></a>**Lease Time**
    - *set by the server: Lease Time after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Lease Time).
        - every configuration: server refuses Obtain Lease: Operation Not Supported: Operation not supported by this server: ObtainLease
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-link"></a>**Link**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 854
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *set by the server: Link after Certify (of a public key the server holds)*. Sent: Certify (of a public key the server holds); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: server refuses Certify: Invalid Field: Invalid Request: Certify from Subject: the subject name is not found in the attributes
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign\|CertificateSign (should start with 0x) at line 1 column 874
        - noted: the subject is in the structure of the vendor
        - noted: the server's value: Link(Link { link_type: CertificateLink, linked_object: Id("\<id\>") })
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 970
        - noted: the server's value: Link(Link { link_type: PublicKeyLink, linked_object: Id("\<id\>") })
- <a id="check-16-name"></a>**Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 853
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-never-extractable"></a>**Never Extractable**
    - *set by the server: Never Extractable after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Never Extractable).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: NeverExtractable(false)
    - *true for a key created not extractable*. Sent: Create (AES-256, Extractable false); Get Attributes (Never Extractable).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 735
- <a id="check-16-nist-key-type"></a>**NIST Key Type**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 762
- <a id="check-16-nist-security-category"></a>**NIST Security Category**
    - *3, for ML-DSA-65*. Sent: Create Key Pair (ML-DSA-65, NIST Security Category 3 for the private key); Get Attributes (NIST Security Category) of the private key.
        - KMIP 2.0, every transport: not in this version: NIST Security Category does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: NIST Security Category does not exist in KMIP 2.1
- <a id="check-16-object-class"></a>**Object Class**
    - *User, for a key created without it*. Sent: Create (AES-256); Get Attributes (Object Class).
        - KMIP 2.0, every transport: not in this version: Object Class does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Object Class does not exist in KMIP 2.1
- <a id="check-16-object-group"></a>**Object Group**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 756
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ObjectGroup("kmipkit-interop-group")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-object-type"></a>**Object Type**
    - *set by the server: Object Type after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Object Type).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: ObjectType(SymmetricKey)
- <a id="check-16-opaque-data-type"></a>**Opaque Data Type**
    - *set by the server: Opaque Data Type after Register (Opaque Object)*. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-original-creation-date"></a>**Original Creation Date**
    - *set by the server: Original Creation Date after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Original Creation Date).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: OriginalCreationDate(1798644090)
        - noted: the server's value: OriginalCreationDate(1798644133)
        - noted: the server's value: OriginalCreationDate(1798644169)
        - noted: the server's value: OriginalCreationDate(1798644214)
        - noted: the server's value: OriginalCreationDate(1798644273)
        - noted: the server's value: OriginalCreationDate(1798644325)
- <a id="check-16-pkcs12-friendly-name"></a>**PKCS#12 Friendly Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 767
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Pkcs12FriendlyName("kmipkit-interop-friendly")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Add Attribute: Invalid Message: unknown variant \`PKCS_12FriendlyName\`, expected one of \`ActivationDate\`, \`AlternativeName\`, \`AlwaysSensitive\`, \`ApplicationSpecificInformation\`, \`ArchiveDate\`, \`AttributeIndex\`, \`CertificateAttributes\`, \`CertificateType\`, \`CertificateLength\`, \`Comment\`, \`CompromiseDate\`, \`CompromiseOccurrenceDate\`, \`ContactInformation\`, \`Critical\`, \`CryptographicAlgorithm\`, \`CryptographicDomainParameters\`, \`CryptographicLength\`, \`CryptographicParameters\`, \`CryptographicUsageMask\`, \`DeactivationDate\`, \`Description\`, \`Destroy
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-process-start-date"></a>**Process Start Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 763
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProcessStartDate(4102448400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-protect-stop-date"></a>**Protect Stop Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 762
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectStopDate(4102452000)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-protection-level"></a>**Protection Level**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 744
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionLevel(High)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-protection-period"></a>**Protection Period**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Protection Period) (Protection Period must be a Interval, found a Long Integer)
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 741
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionPeriod(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Protection Period) (Protection Period must be a Interval, found a Long Integer)
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-protection-storage-mask"></a>**Protection Storage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, Protection Storage Masks: Software, Hardware); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Create: Invalid Message: Failed to parse RequestMessage: invalid type: map, expected struct ProtectionStorageMasks
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Invalid Message: invalid type: map, expected struct ProtectionStorageMasks
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-16-quantum-safe"></a>**Quantum Safe**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 734
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (QuantumSafe(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-random-number-generator"></a>**Random Number Generator**
    - *set by the server: Random Number Generator after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Random Number Generator).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: RandomNumberGenerator(RngParameters { rng_algorithm: Drbg, cryptographic_algorithm: Some(Aes), cryptographic_length: Some(256), hashing_algorithm: None, drbg_algorithm: Some(Ctr), recommended_curve: None, fips186_variation: None, prediction_resistance: Some(false) })
- <a id="check-16-revocation-reason"></a>**Revocation Reason**
    - *set by the server: Revocation Reason after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Revocation Reason).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: RevocationReason(RevocationReason { code: KeyCompromise, message: Some("kmipkit interoperability test") })
- <a id="check-16-rotate-automatic"></a>**Rotate Automatic**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 738
- <a id="check-16-rotate-date"></a>**Rotate Date**
    - *set by the server: Rotate Date after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Date).
        - KMIP 2.0, every transport: not in this version: Rotate Date does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: RotateDate(1798644214)
        - noted: the server's value: RotateDate(1798644273)
        - noted: the server's value: RotateDate(1798644325)
- <a id="check-16-rotate-generation"></a>**Rotate Generation**
    - *set by the server: Rotate Generation after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Generation).
        - KMIP 2.0, every transport: not in this version: Rotate Generation does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: RotateGeneration(1)
- <a id="check-16-rotate-interval"></a>**Rotate Interval**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Rotate Interval) (Rotate Interval must be a Interval, found a Long Integer)
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 739
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateInterval(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Rotate Interval) (Rotate Interval must be a Interval, found a Long Integer)
- <a id="check-16-rotate-latest"></a>**Rotate Latest**
    - *set by the server: Rotate Latest after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest).
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: RotateLatest(true)
    - *not true on the key that was replaced*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of each key.
        - KMIP 2.0, every transport: not in this version: Rotate Latest does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the replaced key has the attribute
- <a id="check-16-rotate-name"></a>**Rotate Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Create: Invalid Field: Invalid Request: Create: rotate_name ('kmipkit-interop-rotated') must equal the key's unique_identifier ('\<id\>') — set the key ID to the keyset name at creation time
        - noted: the standard way: server refuses Create: Invalid Field: Invalid Request: Create: rotate_name ('kmipkit-interop-rotated') must equal the key's unique_identifier ('\<id\>') — set the key ID to the keyset name at creation time
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 873
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: server refuses Add Attribute: Invalid Field: Invalid Request: AddAttribute: rotate_name ('kmipkit-interop-rotated') must equal the key's UID ('\<id\>') — create the key with the keyset name as its ID
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the Rotate Name is the Unique Identifier of the object: a rule of the server
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *written as a Text String, as KMIP 3.0 writes it*. Sent: Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand.
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Create: Invalid Field: Invalid Request: Create: rotate_name ('kmipkit-interop-rotated') must equal the key's unique_identifier ('\<id\>') — set the key ID to the keyset name at creation time
        - noted: the standard way: server refuses Create: Invalid Field: Invalid Request: Create: rotate_name ('kmipkit-interop-rotated') must equal the key's unique_identifier ('\<id\>') — set the key ID to the keyset name at creation time
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 757
- <a id="check-16-rotate-offset"></a>**Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Rotate Offset) (Rotate Offset must be a Interval, found a Long Integer)
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 736
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Rotate Offset) (Rotate Offset must be a Interval, found a Long Integer)
- <a id="check-16-sensitive"></a>**Sensitive**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Sensitive(true)); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 732
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Sensitive(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *set by the server: Sensitive after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Sensitive).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: Sensitive(false)
    - *a sensitive key is not returned in the clear*. Sent: Create (AES-256, Sensitive true); Create (AES-256); Get of the second, which must work; Get of the first, which must fail.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 732
        - noted: Get is refused with Sensitive
- <a id="check-16-short-unique-identifier"></a>**Short Unique Identifier**
    - *set by the server, as the library reads it*. Sent: Create (AES-256); Get Attributes (Short Unique Identifier).
        - every configuration: wrong result: Get Attributes returns None
        - noted: the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Short Unique Identifier) (Short Unique Identifier must be a Byte String, found a Text String)
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *set by the server, accepting a Text String where the standard has a Byte String*. Sent: Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: 64 bytes: "d7ec3bb16343f3e2404cf8864f9ae7fe7702b225faab0294f0a14b3cfb8fc3cf"
        - noted: 64 bytes: "38d4a01c936da3df988c7e486c731476ffc9666268b73f90570e076b18e9062a"
        - noted: 64 bytes: "8976a94353643f4ddc36808a5c47a4860d2dcc88a06de81995c5e6b3982c6302"
        - noted: 64 bytes: "822ac7dce8c3769d3344963c5c8f60950816958fb18feec5c02ccf865838044c"
        - noted: 64 bytes: "1882bcadae113007cff972086e4a3969197a69a5c4caca717047b536df74d450"
        - noted: 64 bytes: "e49d0155ae2288aee3ff68de827bd393df3a6265a86172ca1174d0cc71de3032"
- <a id="check-16-sign-counter"></a>**Sign Counter**
    - *goes up with each Sign*. Sent: Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter) before and after: 0, 1.
        - KMIP 2.0, every transport: not in this version: Sign Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Sign Counter does not exist in KMIP 2.1
- <a id="check-16-signature-verify-counter"></a>**Signature Verify Counter**
    - *goes up with each Signature Verify*. Sent: Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once (Valid); Get Attributes (Signature Verify Counter) before and after: 0, 1.
        - KMIP 2.0, every transport: not in this version: Signature Verify Counter does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Signature Verify Counter does not exist in KMIP 2.1
- <a id="check-16-state"></a>**State**
    - *set by the server: State after Create (AES-256); Activate*. Sent: Create (AES-256); Activate; Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: State(Active)
    - *set by the server: State after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (State).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: State(Destroyed)
- <a id="check-16-unique-identifier"></a>**Unique Identifier**
    - *set by the server: Unique Identifier after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Unique Identifier).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: the server's value: UniqueIdentifier(Id("\<id\>"))
- <a id="check-16-usage-limits"></a>**Usage Limits**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 839
    - *the count goes down with use*. Sent: Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) three times; Get Attributes (Usage Limits).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 836
        - noted: after three uses: Some(UsageLimits(UsageLimits { total: 2, count: Some(0), unit: Object }))
        - noted: the third Encrypt is refused with Permission Denied
- <a id="check-16-vendor-attribute"></a>**Vendor Attribute**
    - *a vendor attribute, set with Create and read back*. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: [AttributeValue: (hidden)] })); Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 913
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: [AttributeValue: (hidden)] })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-16-x509-certificate-identifier"></a>**X.509 Certificate Identifier**
    - *set by the server: X.509 Certificate Identifier after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Identifier).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the subject is in the structure of the vendor
        - noted: the standard way: server refuses Certify a certificate request: Feature Not Supported: Not Supported: Certify: issuing a certificate from a CSR requires an issuer; set a Link of type PrivateKeyLink to the issuer private key (and CertificateLink to the issuer certificate) in the request Attributes
        - noted: the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
    - *set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Identifier).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- <a id="check-16-x509-certificate-issuer"></a>**X.509 Certificate Issuer**
    - *set by the server: X.509 Certificate Issuer after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Issuer).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the subject is in the structure of the vendor
        - noted: the standard way: server refuses Certify a certificate request: Feature Not Supported: Not Supported: Certify: issuing a certificate from a CSR requires an issuer; set a Link of type PrivateKeyLink to the issuer private key (and CertificateLink to the issuer certificate) in the request Attributes
        - noted: the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
    - *set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Issuer).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
- <a id="check-16-x509-certificate-subject"></a>**X.509 Certificate Subject**
    - *set by the server: X.509 Certificate Subject after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Subject).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the subject is in the structure of the vendor
        - noted: the standard way: server refuses Certify a certificate request: Feature Not Supported: Not Supported: Certify: issuing a certificate from a CSR requires an issuer; set a Link of type PrivateKeyLink to the issuer private key (and CertificateLink to the issuer certificate) in the request Attributes
        - noted: the standard way: server refuses Certify a certificate request: Unknown Enumeration: Unknown enumeration value: "PKCS_10" for CertificateRequestType
    - *set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Subject).
        - every configuration: wrong result: Get Attributes does not return the attribute
        - noted: the standard way: server refuses Register: Unknown Enumeration: Unknown enumeration value: "X_509" for CertificateType
### What each KMIP version defines

- <a id="check-17-query-operations-only-operations-of-the-version"></a>**Query Operations: only operations of the version**
    - *the answer in this version*: pass. Sent: Query (Query Operations).
        - noted: 39 operations listed
        - noted: 42 operations listed
- <a id="check-17-query-objects-only-object-types-of-the-version"></a>**Query Objects: only object types of the version**
    - *the answer in this version*: pass. Sent: Query (Query Objects).
        - noted: 8 object types listed
- <a id="check-17-get-attributes-every-attribute-as-the-version-defines-it"></a>**Get Attributes: every attribute as the version defines it**
    - *all those of a symmetric key*. Sent: Create (AES-256); Get Attributes with no Attribute Reference.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass only the flexible way; the standard way: library error at Get Attributes: the response cannot be read: KMIPKit: the server's answer has attributes that are not as KMIP defines them (Short Unique Identifier) (Short Unique Identifier must be a Byte String, found a Text String)
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: could not be read: Short Unique Identifier
        - noted: 18 attributes read
- <a id="check-17-links-link-20-21-an-attribute-for-each-type-30"></a>**Links: Link (2.0, 2.1), an attribute for each type (3.0)**
    - *between the keys of a pair*. Sent: Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 858
- <a id="check-17-groups-object-group-20-21-group-link-30"></a>**Groups: Object Group (2.0, 2.1), Group Link (3.0)**
    - *Locate finds the objects of a group*. Sent: Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-17-unique-identifier-a-name-reference-30"></a>**Unique Identifier: a Name Reference (3.0)**
    - *Get of an object by its Name*. Sent: Create (AES-256, Name); Get (Unique Identifier: a Name Reference).
        - KMIP 2.0, every transport: not in this version: Name Reference does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Name Reference does not exist in KMIP 2.1
### Changing keys and algorithms: what the server does by itself

- <a id="check-18-re-key-the-name-moves-to-the-new-key"></a>**Re-key: the Name moves to the new key**
    - *an Active AES key with a Name*. Sent: Create (with a Name); Activate; Re-key; Get Attributes (Name) of both.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: Names of the new key: ["\<name\>"]; of the old key: []
- <a id="check-18-re-key-the-old-key-still-decrypts"></a>**Re-key: the old key still decrypts**
    - *what it encrypted before*. Sent: Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt with it.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - noted: State of the old key after Re-key: Deactivated
- <a id="check-18-re-key-a-new-cryptographic-length"></a>**Re-key: a new Cryptographic Length**
    - *AES-128 to AES-256*. Sent: Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the new key.
        - every configuration: server refuses Re-key: Invalid Field: ReKey: changing the cryptographic length is not allowed. Use Create/CreateKeyPair for a different key size.
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-18-locate-by-name-and-state-the-key-in-use-after-re-key"></a>**Locate by Name and State: the key in use after Re-key**
    - *Name and State Active*. Sent: Create (with a Name); Activate; Re-key; Locate (Name, State Active).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-18-locate-by-rotate-name-and-rotate-latest"></a>**Locate by Rotate Name and Rotate Latest**
    - *after Re-key*. Sent: Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; Re-key; Locate (Rotate Name, Rotate Latest true).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Create: Invalid Field: Invalid Request: Create: rotate_name ('\<name\>') must equal the key's unique_identifier ('\<id\>') — set the key ID to the keyset name at creation time
        - noted: the standard way: server refuses Create: Invalid Field: Invalid Request: Create: rotate_name ('\<name\>') must equal the key's unique_identifier ('\<id\>') — set the key ID to the keyset name at creation time
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-18-batch-decrypt-with-ephemeral-then-encrypt-of-its-output"></a>**Batch: Decrypt with Ephemeral, then Encrypt of its output**
    - *from one AES key to another*. Sent: Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the output of the Decrypt) with another; Decrypt with that one.
        - every configuration: wrong result: the new key decrypted to 1 bytes, not the 22 of the plaintext: 01
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-18-replacement-links-written-by-the-client"></a>**Replacement links written by the client**
    - *Replacement Object and Replaced Object*. Sent: Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: Replaced Object) to the second; Get Attributes (Link).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-18-rotate-automatic-a-short-interval-rotates-the-key"></a>**Rotate Automatic: a short interval rotates the key**
    - *Rotate Interval of 3 seconds, 4 seconds later*. Sent: Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; Get Attributes (Link: Replacement Object, Rotate Generation) of it and of each replacement.
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport: wrong result: the key has no replacement 4 seconds later
        - noted: Rotate Generation of the key: None; its replacements: []
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-18-quantum-safe-aes-128-for-13-years-is-refused-qs-m-2"></a>**Quantum Safe: AES-128 for 13 years is refused (QS-M-2)**
    - *Protection Level High, Protection Period 409968000 seconds, Quantum Safe true*. Sent: Create (AES-128, Protection Level High, Protection Period 13 years), which must work; the same with Quantum Safe true: the test case QS-M-2 expects Operation Failed.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create without Quantum Safe: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
        - noted: refused: Some(GeneralFailure) Some("NOT_SAFE")
- <a id="check-18-opaque-object-last-change-date-follows-a-change"></a>**Opaque Object: Last Change Date follows a change**
    - *a Name added*. Sent: Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add Attribute (Name); Get Attributes (Last Change Date).
        - every configuration: wrong result: Register left no Last Change Date
        - noted: Digest: present
        - noted: the standard way: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: no enumeration names are known for this tag; write "Unknown" in hexadecimal (ResponseMessage/BatchItem/ResponsePayload/OpaqueObject/OpaqueDataType: no enumeration names are known for this tag; write "Unknown" in hexadecimal)
- <a id="check-18-protect-stop-date-past-it-encrypt-is-refused"></a>**Protect Stop Date: past it, Encrypt is refused**
    - *5 seconds after Create, 7 seconds later*. Sent: Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
        - noted: refused: Some(WrongKeyLifecycleState) Some("DENIED")
- <a id="check-18-set-constraints-a-create-outside-them-is-refused"></a>**Set Constraints: a Create outside them is refused**
    - *symmetric keys of 256 bits only*. Sent: Create (AES-128), which must work; Get Constraints; Set Constraints (Object Types: Symmetric Key; Attributes: Cryptographic Length 256); Create (AES-128); Create (AES-256); Set Constraints (those of before, none or else empty); Get Constraints.
        - KMIP 2.0, every transport: not in this version: Operation Get Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport: server refuses Set Constraints: Permission Denied: SetConstraints requires a configured Crypto Officer
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
- <a id="check-18-application-specific-information-two-instances-in-one-create"></a>**Application Specific Information: two instances in one Create**
    - *two namespaces*. Sent: Create (AES-256, two Application Specific Information); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: server refuses Create: Invalid Message: Failed to parse RequestMessage: duplicate field \`ApplicationSpecificInformation\`
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: server refuses Create: Invalid Message: duplicate field \`ApplicationSpecificInformation\`
        - noted: the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-18-application-specific-information-1024-characters-of-application-data"></a>**Application Specific Information: 1024 characters of Application Data**
    - *a JSON text of 1024 characters*. Sent: Create (AES-256, Application Specific Information); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
- <a id="check-18-application-specific-information-in-the-common-attributes-of-create-key-pair"></a>**Application Specific Information: in the common attributes of Create Key Pair**
    - *RSA-2048*. Sent: Create Key Pair (Application Specific Information in the common attributes); Get Attributes of both keys.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 1047
        - noted: the private key: ["kmipkit-agility: pair"]
        - noted: the public key: ["kmipkit-agility: pair"]
- <a id="check-18-application-specific-information-kept-by-register"></a>**Application Specific Information: kept by Register**
    - *an AES-256 key*. Sent: Register (Symmetric Key, Application Specific Information); Get Attributes.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
        - noted: the key: ["kmipkit-agility: registered"]
- <a id="check-18-application-specific-information-re-key-gives-it-to-the-new-key"></a>**Application Specific Information: Re-key gives it to the new key**
    - *an Active AES key with one*. Sent: Create (Application Specific Information); Activate; Re-key; Get Attributes of the new key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 682
        - noted: the new key: ["kmipkit-agility: rotated"]
### What Cosmian KMS adds to KMIP

- <a id="check-19-certify-the-subject-in-its-certificate-attributes"></a>**Certify: the subject in its Certificate Attributes**
    - *a public key*. Sent: Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with Cosmian's extension tag); Get of the certificate and of the public key; compare the subject and the key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign\|CertificateSign (should start with 0x) at line 1 column 873
        - noted: subject: [commonName = "\<name\>", countryName = "ES", organizationName = "KMIPKit interoperability"]
- <a id="check-19-vendor-attribute-requested_validity_days"></a>**Vendor Attribute: requested_validity_days**
    - *7 days*. Sent: Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute); Get of the certificate, which must last 7 days.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign\|CertificateSign (should start with 0x) at line 1 column 874
- <a id="check-19-vendor-attribute-x509-extension"></a>**Vendor Attribute: x509-extension**
    - *Basic Constraints*. Sent: Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute, with a Basic Constraints that is critical and has a path length of 0); Get of the certificate, which must have it.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign\|CertificateSign (should start with 0x) at line 1 column 874
- <a id="check-19-import-a-pkcs12-with-its-password-in-the-link"></a>**Import: a PKCS#12 with its password in the link**
    - *an EC P-256 key*. Sent: Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked Object Identifier is the password itself); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Import: Unknown Enumeration: Unknown enumeration value: "PKCS_12PasswordLink" for LinkType
- <a id="check-19-vendor-attribute-tag"></a>**Vendor Attribute: tag**
    - *set, read and located by*. Sent: Create (AES-256); Add Attribute (the Vendor Attribute); Get Attributes, by its name; Locate, by its value, which must find the key and nothing else.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
    - *deleted*. Sent: Create (AES-256); Add Attribute (the Vendor Attribute); Delete Attribute, by its name; Get Attributes, by its name, and Locate, by its value, which must find nothing.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 871
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 872
- <a id="check-19-opaque-data-type-vendor"></a>**Opaque Data Type: Vendor**
    - *100 bytes*. Sent: Register (Opaque Object, Opaque Data Type 0x80123456); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: library error at Get: the response cannot be read: KMIPKit: the server's answer is not KMIP in JSON: no enumeration names are known for this tag; write "Vendor" in hexadecimal (ResponseMessage/BatchItem/ResponsePayload/OpaqueObject/OpaqueDataType: no enumeration names are known for this tag; write "Vendor" in hexadecimal)
- <a id="check-19-recommended-curve-curve-ed25519-and-curve-ed448"></a>**Recommended Curve: Curve Ed25519 and Curve Ed448**
    - *Ed25519*. Sent: Create Key Pair; Get Attributes (Cryptographic Domain Parameters) of the public key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 861
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 862
    - *Ed448*. Sent: Create Key Pair; Get Attributes (Cryptographic Domain Parameters) of the public key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 859
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Sign (should start with 0x) at line 1 column 860
- <a id="check-19-aes-gcm-siv"></a>**AES-GCM-SIV**
    - *AES-256, Cosmian's Block Cipher Mode 0x80000002*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode 0x80000002, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 684
- <a id="check-19-aes-gmac-the-iv-before-the-tag"></a>**AES-GMAC, the IV before the tag**
    - *AES-256*. Sent: Register (AES-256 key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode GCM); check IV \|\| tag with OpenSSL; MAC Verify (valid, then other data).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: MACGenerate\|MACVerify (should start with 0x) at line 1 column 690
- <a id="check-19-rsa-oaep-with-aes-128-gcm-hybrid"></a>**RSA-OAEP with AES-128-GCM (hybrid)**
    - *an RSA key, Cryptographic Algorithm AES*. Sent: Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic Algorithm AES); Decrypt with the private key.
        - every configuration: server refuses Encrypt: General Failure: Unexpected server error: Unable to encrypt with RSA: algorithm not supported for encrypting: AES
        - noted: the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Sign\|Decrypt\|UnwrapKey (should start with 0x) at line 1 column 690
- <a id="check-19-ecies-nist-curves"></a>**ECIES (NIST curves)**
    - *P-256*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 973
        - noted: 81 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
    - *P-384*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 973
        - noted: 97 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
    - *P-521*. Sent: Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 973
        - noted: 115 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
    - *Get wrapped with a P-256 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt\|UnwrapKey (should start with 0x) at line 1 column 983
- <a id="check-19-salsa-sealed-box-x25519"></a>**Salsa sealed box (X25519)**
    - *an X25519 pair*. Sent: Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt (should start with 0x) at line 1 column 980
        - noted: 80 bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce absent, tag absent
    - *Get wrapped with a X25519 public key; Import it back with the private key*. Sent: Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Create Key Pair: Invalid Message: Invalid value for integer hex String: Decrypt\|UnwrapKey (should start with 0x) at line 1 column 990
- <a id="check-19-key-wrapping-aes-gcm-the-iv-inside-the-wrapped-key"></a>**Key wrapping: AES-GCM, the IV inside the wrapped key**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Encrypt\|Decrypt\|WrapKey\|UnwrapKey (should start with 0x) at line 1 column 702
- <a id="check-19-key-wrapping-rsa-aes-ckm_rsa_aes_key_wrap"></a>**Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP)**
    - *Get wrapped (Padding Method None, SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - KMIP 2.0 over TTLV/TLS and TTLV/HTTPS; KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.0 over JSON/HTTPS; KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses Register: Invalid Message: Invalid value for integer hex String: Verify\|Encrypt\|WrapKey (should start with 0x) at line 1 column 689
### The cases in files

- <a id="check-20-those-of-the-product"></a>**Those of the product**
    - *AES-GCM-SIV-1*. Sent: the requests of the case AES-GCM-SIV-1-21.
        - KMIP 2.0, every transport: not in this version: the case is of KMIP 2.1
        - KMIP 2.1 over TTLV/TLS and TTLV/HTTPS: pass
        - KMIP 2.1 over JSON/HTTPS: pass only the flexible way; the standard way: server refuses step 1: InvalidMessage: TextString("Invalid value for integer hex String: Encrypt\|Decrypt (should start with 0x) at line 1 column 557")
        - noted: the flexible way takes any correlation value in the header of a response
        - noted: and it writes values as numbers, and what is of the vendor by its name
- <a id="check-20-those-of---vendor-cases"></a>**Those of --vendor-cases**
    - *every case*. Sent: the requests of the cases.
        - every configuration: not run: needs --vendor-cases

<!-- End of the list of the report. -->
