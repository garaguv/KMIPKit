# keytend-kmip-server 0.10.0-rc.1

| | |
|---|---|
| Server | [`keytend-kmip-server`](https://github.com/keytend/keytend-kmip-server) 0.10.0-rc.1, a release candidate of 2026-11-09, Apache-2.0: a young KMIP server for tests. Its own documentation says that it is experimental and not for production use. |
| When | 2026-12-30, with a build of KMIPKit 1.6.1, before its release |
| KMIP versions | 2.0 and 2.1, and 3.0 (the Committee Specification Draft 02), which has to be turned on. It also has 1.0 to 1.4, which KMIPKit does not speak. |
| Transports and encodings | TTLV over TLS; TTLV, JSON and XML over HTTPS |
| Checks | 6812 of the suite `kmip`, in twelve configurations |
| Pass | 5432, all with the library as it is by default |
| Do not pass | 1380. Most are algorithms, formats and attributes that the server does not offer and refuses cleanly; the rest are the differences below. |

Below the tables: [the differences](#the-differences), each with whose it is, and [every check](#every-check).

What a program should know:

- **It is the first server of somebody else that speaks XML to the library.** The outcome of every check is the same
  over TTLV on TLS and over TTLV, JSON and XML on HTTPS, in each version, and with the three forms in which the server
  can write its JSON and XML (`compatible`, `readable` and `hex`).
- **Its profile sets nothing.**
- **A wrapping key has to have its *Cryptographic Parameters***
  ([K14](#k14-a-wrapping-key-has-to-say-its-cryptographic-parameters)).
- **In KMIP 3.0, *Deactivate* takes no reason**, so that retiring a key as KMIPKit does it fails
  ([K4](#k4-deactivate-refuses-a-deactivation-reason)). In 2.1 it works.
- Of the post-quantum algorithms, ML-KEM, ML-DSA and SLH-DSA work in KMIP 3.0.
- The differences have not been reported to the maker.

| KMIP | Pass, in each of the four transports |
|---|---:|
| 2.0 | 442 of 537 |
| 2.1 | 448 of 561 |
| 3.0 | 468 of 605 |

The programs in the eight languages give the same outcome for every check.

## The other suites

In Rust, over the four transports. What was not run is in no total.

| Suite | 2.0 | 2.1 | 3.0 | What does not pass |
|---|---:|---:|---:|---|
| `client` | 18 of 18 | 18 of 18 | 17 of 18 | Retiring a key ([K4](#k4-deactivate-refuses-a-deactivation-reason)) |
| `client:listener`, *Notify* and *Put*, over TTLV on TLS | 1 of 1 | 1 of 1 | — | The server does not send them in 3.0 |
| `data` | 20 of 20 | 20 of 20 | 20 of 20 | |
| `signing` | 11 of 13 | 11 of 13 | 11 of 13 | Ed25519, which the server does not have |
| `agility` | 22 of 24 | 22 of 24 | 23 of 25 | [K6](#k6-ephemeral-is-not-read) and [K7](#k7-certify-needs-the-certificate-of-an-authority-of-the-client) |
| `post-quantum` | 2 of 12 | 2 of 12 | 37 of 40 | The algorithms before 3.0, RSASVE, and [K10](#k10-only-the-groups-of-nist-for-the-exchange-of-keys) |
| `tools` | 18 of 18 | 19 of 19 | 17 of 19 | [K4](#k4-deactivate-refuses-a-deactivation-reason) |
| `transfer`, to a second one without KMIP 3.0 | 13 of 13 | 13 of 13 | — | Three of them only with *Register* ([K15](#k15-import-asks-for-every-attribute-the-object-had)) |
| `transfer`, to a second one with KMIP 3.0 | 10 of 13 | 10 of 13 | 1 of 13 | [K16](#k16-object-class-in-register) and [K4](#k4-deactivate-refuses-a-deactivation-reason) |
| `oasis`, over HTTPS | 111 of 147 | 116 of 183 | 136 of 238 | Most of those that pass do so only the flexible way ([K22](#k22-the-client-correlation-value-comes-back)). The cases that fail were not analysed one by one. CS-AC-M-2 fails for the case itself: its signature needs a salt of 222 bytes and MGF1 with SHA-256, and gives neither, whose defaults in KMIP are others |

`security` and `load` were not run. *Re-Provision* was not tried.

## Its profile

Built in from 1.6.1 on, `profiles::keytend_kmip_server("0.10.0")` ([profiles](../profiles.md#profiles)), and it sets
nothing: the server needs no setting of the connection. [`kmipkit-probe`](../probe.md) 1.6.1 measured it (run `e8db8b3e`, 2026-12-30) over the
four transports, in the three versions, and again with the other two forms of its JSON and XML, and its profile has no
settings: the server reads the standard forms of names, enumerations, masks, numbers and dates. The probe tries an
enumeration, not all of them, so it does not see [K21](#k21-two-enumerations-are-not-read-by-name-in-json-and-xml). The product, its version and its vendor were given by hand:
the server says only its vendor identification, `keytend-kmip-server`, and the probe takes no version with a suffix
(`--product-version 0.10.0`).

[Detection](../profiles.md#detecting-the-profile-of-a-server) does not suggest it, since the server does not say its
version: the program names it.

## How it was run

The image of the release, with its signatures checked, in containers on a network with no way out, with certificates made for it, a
policy that allows every operation, and an empty store in memory:
[how to do it again](../../verifications/README.md#keytend-kmip-server). What was not its default: KMIP 3.0
(`--experimental-v3`), Triple DES, the curves other than those of NIST, the operation *Interop*, and an authority for *Validate*.

## What KMIPKit does against it, table by table

The summary and the tables of the run. The column *Comment* says, for each row that does not pass, whose it is and the difference that
explains it, below, or "Refused by the server" when the server only refused what it does not offer.

<!-- The tables below are copied from the report by `cargo xtask server-pages`. -->

## Summary

> [!WARNING]
> The server has defaults of its own: Certificate (Sensitive false, Extractable true, Lease Time, whose value is not shown, Protection Storage Mask, whose value is not shown); Symmetric Key (Cryptographic Algorithm AES, Key Format Type, whose value is not shown, Cryptographic Usage Mask, whose value is not shown, Sensitive false, Extractable true, Lease Time, whose value is not shown, Protection Storage Mask, whose value is not shown); Public Key (Cryptographic Algorithm RSA, Cryptographic Usage Mask, whose value is not shown, Sensitive false, Extractable true, Lease Time, whose value is not shown, Protection Storage Mask, whose value is not shown); Private Key (Cryptographic Algorithm RSA, Cryptographic Usage Mask, whose value is not shown, Sensitive false, Extractable true, Lease Time, whose value is not shown, Protection Storage Mask, whose value is not shown); Secret Data (Cryptographic Usage Mask, whose value is not shown, Sensitive false, Extractable true, Lease Time, whose value is not shown, Protection Storage Mask, whose value is not shown); Opaque Object (Sensitive false, Extractable true, Lease Time, whose value is not shown, Protection Storage Mask, whose value is not shown). They apply to what this program asks too: the server may refuse a request or fill it in, so a failure may be theirs.

A *check* is one thing tried in one configuration (KMIP version, transport and encoding). Its outcome is one of: **pass** (the server did it and the result was verified, with KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not pass that way, and passed with KMIPKit's options to adapt to a server turned on); **server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit could not write the request or read the response); **wrong result** (everything was exchanged, and the result is not what it must be); **not in this version** (KMIPKit says the request does not exist in that KMIP version, so nothing was sent); **transport error**; **not run** (it needs an option of the run or an operation of the server that is not there, and the report says which).

Each suite has its own result, of the checks that were tried: what was not run, or is not in a version of KMIP, is no failure and is in no total. The results of the suites are not added: each says something else.

Every check is tried **the standard way** first. If it does not pass, it is tried again, from the start, **the flexible way**: `EnumerationNames::Hexadecimal` (enumeration values written as numbers in JSON and XML, the other form the KMIP Profiles define), `MaskNames::Number` (masks written as their numbers instead of the names of their bits, the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read without the attributes that are not as KMIP defines them, which are kept apart). Passing either way counts as compatible, and the outcome says which; a check fails only if both ways fail, and then the outcome shown is that of the flexible way, the furthest the check got, with the standard way's failure as a note ("the standard way: ...") when it was another.

| Suite | Result | Pass | Flexible only | Fail | Not run |
|---|---:|---:|---:|---:|---:|
| `kmip` | 5432 of 6812 (see the WARNING: a failure may be of the server's settings) | 5432 | 0 | 1380 | 724 |

### `kmip` in each configuration

What KMIP defines, each thing tried by itself, in each version.

| Configuration | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Transport error | Not in this version | Not run |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2.0 TTLV/TLS | 442 | 0 | 88 | 0 | 5 | 2 | 81 | 10 |
| 2.0 TTLV/HTTPS | 442 | 0 | 88 | 0 | 5 | 2 | 81 | 10 |
| 2.0 JSON/HTTPS | 442 | 0 | 88 | 0 | 5 | 2 | 81 | 10 |
| 2.0 XML/HTTPS | 442 | 0 | 88 | 0 | 5 | 2 | 81 | 10 |
| 2.1 TTLV/TLS | 448 | 0 | 102 | 0 | 9 | 2 | 57 | 10 |
| 2.1 TTLV/HTTPS | 448 | 0 | 102 | 0 | 9 | 2 | 57 | 10 |
| 2.1 JSON/HTTPS | 448 | 0 | 102 | 0 | 9 | 2 | 57 | 10 |
| 2.1 XML/HTTPS | 448 | 0 | 102 | 0 | 9 | 2 | 57 | 10 |
| 3.0 TTLV/TLS | 468 | 0 | 120 | 0 | 15 | 2 | 13 | 10 |
| 3.0 TTLV/HTTPS | 468 | 0 | 120 | 0 | 15 | 2 | 13 | 10 |
| 3.0 JSON/HTTPS | 468 | 0 | 120 | 0 | 15 | 2 | 13 | 10 |
| 3.0 XML/HTTPS | 468 | 0 | 120 | 0 | 15 | 2 | 13 | 10 |

A check that is the evidence for two tables (for example, *Query Server Information* for the operation *Query* and for the base object *Server Information*) is counted in both, and one of `post-quantum` also in the suite it is of.

### How to read the tables

- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did not; N/A KMIPKit does not send it in that version because the standard does not define it there; · nothing was tried, or it was not run and the list at the end says why. When the transports disagree the cell lists them.
- **Passed**: checks passed / checks run for that version, over every transport; in brackets, how many of them only the flexible way.
- **≠**: the transports disagree. Every ≠, 🔧, ❌ and ⚠️ is explained in the detail list at the end.

## 1. Operations by KMIP version

| Operation | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Activate | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Add Attribute | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Adjust Attribute | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-1-adjust-attribute)) |
| Archive | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Cancel | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Certify | ❌ | ❌ | ❌ | 0/12 | 0/12 | 0/12 |  | The server's design: [K7](#k7-certify-needs-the-certificate-of-an-authority-of-the-client) Certify needs the certificate of an authority of the client |
| Check | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Create | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Create Credential | N/A | N/A | ❌ | – | – | 0/20 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| Create Group | N/A | N/A | ❌ | – | – | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| Create Key Pair | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Create Split Key | ✅ | ✅ | ⚠️ | 20/20 | 20/20 | 12/20 |  | Not the server's: it follows KMIP: [K17](#k17-create-split-key-in-kmip-30-asks-for-the-polynomial) Create Split Key in KMIP 3.0 asks for the polynomial |
| Create User | N/A | N/A | ❌ | – | – | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| Deactivate | N/A | N/A | ✅ | – | – | 4/4 |  |  |
| Decapsulate | N/A | N/A | ⚠️ | – | – | 4/8 |  | Refused by the server ([checks](#check-1-decapsulate)) |
| Decrypt | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Delegated Login | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Delete Attribute | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Derive Key | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Destroy | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Discover Versions | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Encapsulate | N/A | N/A | ⚠️ | – | – | 4/8 |  | Refused by the server ([checks](#check-1-encapsulate)) |
| Encrypt | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Export | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Get | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| Get Attribute List | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Get Attributes | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| Get Constraints | N/A | ✅ | ✅ | – | 4/4 | 4/4 |  |  |
| Get Usage Allocation | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Hash | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Import | ❌ | ❌ | ❌ | 0/12 | 0/12 | 0/12 |  | Neither: [K15](#k15-import-asks-for-every-attribute-the-object-had) Import asks for every attribute the object had |
| Interop | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Join Split Key | ✅ | ✅ | ⚠️ | 16/16 | 16/16 | 8/16 |  | Not the server's: it follows KMIP: [K17](#k17-create-split-key-in-kmip-30-asks-for-the-polynomial) Create Split Key in KMIP 3.0 asks for the polynomial |
| Locate | ⚠️ | ⚠️ | ⚠️ | 108/116 | 108/132 | 100/124 |  | Refused by the server ([checks](#check-1-locate)) |
| Log | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Login | ✅ | ✅ | ❌ | 4/4 | 4/4 | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| Logout | ✅ | ✅ | ❌ | 4/4 | 4/4 | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| MAC | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| MAC Verify | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Modify Attribute | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Notify | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-1-notify)) |
| Obliterate | N/A | N/A | ✅ | – | – | 4/4 |  |  |
| Obtain Lease | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Neither: [K20](#k20-no-lease-before-the-object-is-active) No lease before the object is active |
| PKCS#11 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Ping | N/A | ✅ | ✅ | – | 4/4 | 4/4 |  |  |
| Poll | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Process | N/A | ✅ | ✅ | – | 8/8 | 8/8 |  |  |
| Put | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-1-put)) |
| Query | ✅ | ✅ | ⚠️ | 48/48 | 48/48 | 48/52 |  | Refused by the server ([checks](#check-1-query)) |
| Query Asynchronous Requests | N/A | ✅ | ✅ | – | 8/8 | 8/8 |  |  |
| RNG Retrieve | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| RNG Seed | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Re-Provision | · | · | · | – | – | – |  |  |
| Re-certify | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | The server's design: [K7](#k7-certify-needs-the-certificate-of-an-authority-of-the-client) Certify needs the certificate of an authority of the client |
| Re-key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Re-key Key Pair | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Recover | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Register | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Revoke | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Set Attribute | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Set Constraints | · | · | · | – | – | – |  |  |
| Set Defaults | · | · | · | – | – | – |  |  |
| Set Endpoint Role | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Sign | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Signature Verify | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Validate | ❌ | ❌ | ❌ | 0/8 | 0/8 | 0/8 |  | The server's design: [K7](#k7-certify-needs-the-certificate-of-an-authority-of-the-client) Certify needs the certificate of an authority of the client |

## 2. Messages: batches and the Asynchronous Indicator

| Feature | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Batch: several operations in one message | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Batch: ID Placeholder | ✅ | ✅ | ✅ | 8/8 | 8/8 | 4/4 |  |  |
| Batch Error Continuation Option: Stop (and the default) | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Batch Error Continuation Option: Continue | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Batch Error Continuation Option: Undo | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Asynchronous Indicator: Prohibited | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Asynchronous Indicator: Optional | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Asynchronous Indicator: Mandatory | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Maximum Response Size | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Neither: [K12](#k12-maximum-response-size-too-small-for-any-answer) Maximum Response Size too small for any answer |
| Client Correlation Value | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Message Extension | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |

## 3. Connection: TLS and the network

| Connection | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| TLS 1.2 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| TLS 1.3 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| TLS 1.3 with X25519MLKEM768 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | The server: [K10](#k10-only-the-groups-of-nist-for-the-exchange-of-keys) Only the groups of NIST for the exchange of keys |
| IPv6 | · | · | · | – | – | – |  |  |

## 4. Managed objects

| Managed object | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Certificate | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Certificate Request | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Symmetric Key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Public Key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Private Key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Split Key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Secret Data | ⚠️ | ⚠️ | ⚠️ | 4/8 | 4/8 | 4/8 |  | Refused by the server ([checks](#check-4-secret-data)) |
| Opaque Object | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| PGP Key | ❌ | ❌ | ❌ | 0/8 | 0/8 | 0/8 |  | The server: [K23](#k23-a-pgp-key-needs-its-digital-signature-algorithm) A PGP Key needs its Digital Signature Algorithm |
| User | N/A | N/A | ❌ | – | – | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| Group | N/A | N/A | ❌ | – | – | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| Password Credential | N/A | N/A | ❌ | – | – | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| Device Credential | N/A | N/A | ❌ | – | – | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| One Time Password Credential | N/A | N/A | ❌ | – | – | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| Hashed Password Credential | N/A | N/A | ❌ | – | – | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |

## 5. Base objects

| Base object | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Attribute | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Credential | ⚠️ | ⚠️ | ⚠️ | 8/16 | 8/16 | 4/16 |  | The server's design: [K9](#k9-unknown-users-are-refused) Unknown users are refused |
| Key Block | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Key Value | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Key Wrapping Data | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Key Wrapping Specification | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Server Information | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Extension Information | · | · | · | – | – | – |  |  |
| Data | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Data Length | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Signature Data | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| MAC Data | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Nonce | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Correlation Value | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| Init Indicator | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| Final Indicator | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| RNG Parameters | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Profile Information | · | · | · | – | – | – |  |  |
| Validation Information | · | · | · | – | – | – |  |  |
| Capability Information | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Authenticated Encryption Additional Data | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Authenticated Encryption Tag | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |

## 6. Transparent key structures

| Structure | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Symmetric Key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| DSA Private Key | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| DSA Public Key | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| RSA Private Key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| RSA Public Key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| DH Private Key | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-6-dh-private-key)) |
| DH Public Key | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-6-dh-public-key)) |
| EC Private Key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| EC Public Key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |

## 7. Key format types

| Object: Key Format Type | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Symmetric Key: Raw | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Symmetric Key: Transparent Symmetric Key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Symmetric Key: Opaque | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-7-symmetric-key-opaque)) |
| Secret Data: Raw | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Secret Data: Opaque | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| RSA Private Key: PKCS#1 | ⚠️ | ⚠️ | ⚠️ | 8/12 | 8/12 | 8/12 |  | The server: [K1](#k1-the-default-format-of-get-is-the-format-of-register) The default format of Get is the format of Register |
| RSA Private Key: PKCS#8 | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| RSA Private Key: Transparent RSA Private Key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| RSA Public Key: PKCS#1 | ⚠️ | ⚠️ | ⚠️ | 8/12 | 8/12 | 8/12 |  | The server: [K1](#k1-the-default-format-of-get-is-the-format-of-register) The default format of Get is the format of Register |
| RSA Public Key: PKCS#8 | N/A | N/A | N/A | – | – | – |  |  |
| RSA Public Key: Transparent RSA Public Key | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| RSA Public Key: X.509 | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| EC Private Key: Transparent EC Private Key | ⚠️ | ⚠️ | ⚠️ | 8/12 | 8/12 | 8/12 |  | The server: [K1](#k1-the-default-format-of-get-is-the-format-of-register) The default format of Get is the format of Register |
| EC Private Key: PKCS#8 | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| EC Private Key: ECPrivateKey | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| EC Public Key: Transparent EC Public Key | ⚠️ | ⚠️ | ⚠️ | 8/12 | 8/12 | 8/12 |  | The server: [K1](#k1-the-default-format-of-get-is-the-format-of-register) The default format of Get is the format of Register |
| EC Public Key: PKCS#8 | N/A | N/A | N/A | – | – | – |  |  |
| EC Public Key: X.509 | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| DSA Private Key: Transparent DSA Private Key | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| DSA Public Key: Transparent DSA Public Key | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Certificate: X.509 | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Certificate Request: PKCS#10 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Private Key: PKCS#12 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Neither: [K15](#k15-import-asks-for-every-attribute-the-object-had) Import asks for every attribute the object had |
| ML-KEM Private Key: Seed Private Key | N/A | N/A | ✅ | – | – | 8/8 |  |  |
| ML-KEM Private Key: PKCS#8 | N/A | N/A | ✅ | – | – | 8/8 |  |  |
| ML-KEM Public Key: X.509 | N/A | N/A | ✅ | – | – | 8/8 |  |  |
| ML-DSA Private Key: Seed Private Key | N/A | N/A | ✅ | – | – | 8/8 |  |  |
| ML-DSA Private Key: PKCS#8 | N/A | N/A | ✅ | – | – | 8/8 |  |  |
| ML-DSA Public Key: X.509 | N/A | N/A | ✅ | – | – | 8/8 |  |  |
| Key Compression Type: EC Public Key Type Uncompressed | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Key Compression Type: EC Public Key Type X9.62 Compressed Prime | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |

## 8. Algorithms: symmetric key generation (Create)

| Key | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| AES-128 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| AES-192 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| AES-256 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| AES-512 (for XTS) | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-8-aes-512-for-xts)) |
| ChaCha20-256 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| ChaCha20-Poly1305-256 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| HMAC-SHA1 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| HMAC-SHA224 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| HMAC-SHA256 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| HMAC-SHA384 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| HMAC-SHA512 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| HMAC-SHA3-256 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| HMAC-SHA3-512 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| 3DES-168 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Camellia-256 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-8-camellia-256)) |
| ARIA-256 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-8-aria-256)) |
| SM4-128 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-8-sm4-128)) |
| Twofish-256 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-8-twofish-256)) |
| Secret Data (Create) | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-8-secret-data-create)) |

## 9. Algorithms: key pairs (Create Key Pair)

| Key pair | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| RSA-1024 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-9-rsa-1024)) |
| RSA-2048 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| RSA-3072 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| RSA-4096 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| EC P-192 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-9-ec-p-192)) |
| EC P-224 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| EC P-256 | ✅ | ✅ | ✅ | 16/16 | 16/16 | 16/16 |  |  |
| EC P-384 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| EC P-521 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| EC secp256k1 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| EC brainpoolP256r1 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| X25519 | ❌ | ❌ | ❌ | 0/8 | 0/8 | 0/8 |  | Refused by the server ([checks](#check-9-x25519)) |
| X448 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-9-x448)) |
| Ed25519 | ❌ | ❌ | ❌ | 0/8 | 0/8 | 0/8 |  | Refused by the server ([checks](#check-9-ed25519)) |
| Ed448 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-9-ed448)) |
| DSA-2048 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-9-dsa-2048)) |
| DH-2048 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-9-dh-2048)) |
| ML-KEM-512 | ❌ | ❌ | ✅ | 0/4 | 0/4 | 8/8 |  | Refused by the server ([checks](#check-9-ml-kem-512)) |
| ML-KEM-768 | ❌ | ❌ | ✅ | 0/4 | 0/4 | 8/8 |  | Refused by the server ([checks](#check-9-ml-kem-768)) |
| ML-KEM-1024 | ❌ | ❌ | ✅ | 0/4 | 0/4 | 8/8 |  | Refused by the server ([checks](#check-9-ml-kem-1024)) |
| ML-DSA-44 | ❌ | ❌ | ✅ | 0/4 | 0/4 | 8/8 |  | Refused by the server ([checks](#check-9-ml-dsa-44)) |
| ML-DSA-65 | ❌ | ❌ | ✅ | 0/4 | 0/4 | 8/8 |  | Refused by the server ([checks](#check-9-ml-dsa-65)) |
| ML-DSA-87 | ❌ | ❌ | ✅ | 0/4 | 0/4 | 8/8 |  | Refused by the server ([checks](#check-9-ml-dsa-87)) |
| SLH-DSA-SHA2-128s | ❌ | ❌ | ✅ | 0/4 | 0/4 | 8/8 |  | Refused by the server ([checks](#check-9-slh-dsa-sha2-128s)) |

## 10. Algorithms and modes: Encrypt and Decrypt

| Algorithm | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| AES-GCM | ✅ | ✅ | ✅ | 16/16 | 16/16 | 16/16 |  |  |
| AES-CBC (PKCS#5 padding) | ⚠️ | ⚠️ | ⚠️ | 8/12 | 8/12 | 8/12 |  | Neither: [K11](#k11-aes-cbc-without-a-padding-method) AES-CBC without a Padding Method |
| AES-CBC (no padding) | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| AES-ECB | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| AES-CTR | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| AES-CFB | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| AES-OFB | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| AES-CCM | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-10-aes-ccm)) |
| AES-XTS | ❌ | ❌ | ❌ | 0/8 | 0/8 | 0/8 |  | Refused by the server ([checks](#check-10-aes-xts)) |
| AES Key Wrap (RFC 3394) as a mode of Encrypt | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-10-aes-key-wrap-rfc-3394-as-a-mode-of-encrypt)) |
| AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-10-aes-key-wrap-with-padding-rfc-5649-as-a-mode-of-encrypt)) |
| ChaCha20-Poly1305 | ⚠️ | ⚠️ | ⚠️ | 4/8 | 4/8 | 4/8 |  | Refused by the server ([checks](#check-10-chacha20-poly1305)) |
| ChaCha20 | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| 3DES-CBC | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| RSA-OAEP | ✅ | ✅ | ✅ | 20/20 | 20/20 | 20/20 |  |  |
| RSA PKCS#1 v1.5 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-10-rsa-pkcs1-v15)) |

## 11. Algorithms: Sign and Signature Verify

| Algorithm | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| RSASSA-PSS, SHA-256 | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| RSASSA-PSS, SHA-384 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| RSASSA-PSS, SHA-512 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| RSA PKCS#1 v1.5, SHA-1 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| RSA PKCS#1 v1.5, SHA-256 | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| RSA PKCS#1 v1.5, SHA-384 | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| RSA PKCS#1 v1.5, SHA-512 | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| ECDSA P-256, SHA-256 | ⚠️ | ⚠️ | ⚠️ | 8/12 | 8/12 | 8/12 |  | Refused by the server ([checks](#check-11-ecdsa-p-256-sha-256)) |
| ECDSA P-384, SHA-384 | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| ECDSA P-521, SHA-512 | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| ECDSA secp256k1, SHA-256 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Ed25519 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-11-ed25519)) |
| Ed448 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-11-ed448)) |
| Digested Data (RSASSA-PSS, SHA-256) | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Digested Data (RSA PKCS#1 v1.5, SHA-256) | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Digested Data (ECDSA P-256, SHA-256) | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| ML-DSA-65 | ❌ | ❌ | ✅ | 0/4 | 0/4 | 12/12 |  | Refused by the server ([checks](#check-11-ml-dsa-65)) |
| SLH-DSA-SHA2-128s | ❌ | ❌ | ✅ | 0/4 | 0/4 | 8/8 |  | Refused by the server ([checks](#check-11-slh-dsa-sha2-128s)) |

## 12. Algorithms: MAC and MAC Verify

| Algorithm | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| HMAC-MD5 | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| HMAC-SHA1 | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| HMAC-SHA224 | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| HMAC-SHA256 | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| HMAC-SHA384 | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| HMAC-SHA512 | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| HMAC-SHA3-224 | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| HMAC-SHA3-256 | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| HMAC-SHA3-384 | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| HMAC-SHA3-512 | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| AES-CMAC | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |

## 13. Algorithms: Hash

| Algorithm | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| MD5 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-13-md5)) |
| SHA-1 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| SHA-224 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| SHA-256 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| SHA-384 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| SHA-512 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| SHA-512/224 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| SHA-512/256 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| SHA3-224 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| SHA3-256 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| SHA3-384 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| SHA3-512 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| RIPEMD-160 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-13-ripemd-160)) |

## 14. Algorithms: Derive Key

| Method | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| PBKDF2, SHA-1 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| PBKDF2, SHA-256 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| PBKDF2, SHA-512 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| HKDF, SHA-256 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| HKDF, SHA-512 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| HASH, SHA-256 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| HMAC, SHA-256 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | The server: [K5](#k5-parameters-that-kmip-says-are-ignored-when-deriving-with-hmac) Parameters that KMIP says are ignored when deriving with HMAC |
| ENCRYPT | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Neither: [K18](#k18-fields-that-a-method-of-deriving-does-not-use) Fields that a method of deriving does not use |
| NIST 800-108-C | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Neither: [K18](#k18-fields-that-a-method-of-deriving-does-not-use) Fields that a method of deriving does not use |
| NIST 800-108-F | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Neither: [K18](#k18-fields-that-a-method-of-deriving-does-not-use) Fields that a method of deriving does not use |
| NIST 800-108-DPI | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Neither: [K18](#k18-fields-that-a-method-of-deriving-does-not-use) Fields that a method of deriving does not use |
| Asymmetric Key | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-14-asymmetric-key)) |
| AWS Signature Version 4 | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |

## 15. Algorithms: key wrapping (Get, Export, Register, Import)

| Scheme | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| AES Key Wrap (RFC 3394) | ⚠️ | ⚠️ | ⚠️ | 12/16 | 12/16 | 12/16 |  | Neither: [K15](#k15-import-asks-for-every-attribute-the-object-had) Import asks for every attribute the object had |
| AES Key Wrap with Padding (RFC 5649) | ⚠️ | ⚠️ | ⚠️ | 12/16 | 12/16 | 12/16 |  | Neither: [K15](#k15-import-asks-for-every-attribute-the-object-had) Import asks for every attribute the object had |
| AES-GCM | ❌ | ❌ | ❌ | 0/16 | 0/16 | 0/16 |  | Refused by the server ([checks](#check-15-aes-gcm)) |
| RSA-OAEP | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| RSA PKCS#1 v1.5 | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-15-rsa-pkcs1-v15)) |
| Wrapped for a cloud (RSA-OAEP, then RFC 5649) | ✅ | ✅ | ❌ | 4/4 | 4/4 | 0/4 |  | The server: [K4](#k4-deactivate-refuses-a-deactivation-reason) Deactivate refuses a Deactivation Reason |
| Encoding Option: TTLV Encoding | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Wrapping Method: MAC/sign | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-15-wrapping-method-macsign)) |

## 16. Attributes

| Attribute | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Activation Date | ✅ | ✅ | ✅ | 16/16 | 16/16 | 16/16 |  |  |
| Alternative Name | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Always Sensitive | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Application Specific Information | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Archive Date | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Neither: [K19](#k19-an-archived-object-answers-nothing) An archived object answers nothing |
| Certificate Attributes | ⚠️ | ⚠️ | ⚠️ | 8/12 | 8/12 | 8/12 |  | The server's design: [K7](#k7-certify-needs-the-certificate-of-an-authority-of-the-client) Certify needs the certificate of an authority of the client |
| Certificate Length | ⚠️ | ⚠️ | ⚠️ | 4/8 | 4/8 | 4/8 |  | The server's design: [K7](#k7-certify-needs-the-certificate-of-an-authority-of-the-client) Certify needs the certificate of an authority of the client |
| Certificate Type | ⚠️ | ⚠️ | ⚠️ | 4/8 | 4/8 | 4/8 |  | The server's design: [K7](#k7-certify-needs-the-certificate-of-an-authority-of-the-client) Certify needs the certificate of an authority of the client |
| Certify Counter | N/A | N/A | ❌ | – | – | 0/4 |  | The server: [K3](#k3-the-counters-of-kmip-30-are-not-there) The counters of KMIP 3.0 are not there |
| Comment | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Compromise Date | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Compromise Occurrence Date | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Contact Information | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Credential Link | N/A | N/A | ❌ | – | – | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| Cryptographic Algorithm | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Cryptographic Domain Parameters | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Cryptographic Length | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Cryptographic Parameters | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Cryptographic Usage Mask | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Deactivation Date | ✅ | ✅ | ⚠️ | 12/12 | 12/12 | 8/12 |  | Neither: [K13](#k13-deactivation-date-after-revoke-in-kmip-30) Deactivation Date after Revoke in KMIP 3.0 |
| Deactivation Reason | N/A | N/A | ❌ | – | – | 0/4 |  | The server: [K4](#k4-deactivate-refuses-a-deactivation-reason) Deactivate refuses a Deactivation Reason |
| Decrypt Counter | N/A | N/A | ❌ | – | – | 0/4 |  | The server: [K3](#k3-the-counters-of-kmip-30-are-not-there) The counters of KMIP 3.0 are not there |
| Description | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Destroy Date | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Digest | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Digest: of the Key Material | ✅ | ✅ | ✅ | 20/20 | 20/20 | 20/20 |  |  |
| Digital Signature Algorithm | ⚠️ | ⚠️ | ⚠️ | 4/8 | 4/8 | 4/8 |  | The server's design: [K7](#k7-certify-needs-the-certificate-of-an-authority-of-the-client) Certify needs the certificate of an authority of the client |
| Encrypt Counter | N/A | N/A | ❌ | – | – | 0/4 |  | The server: [K3](#k3-the-counters-of-kmip-30-are-not-there) The counters of KMIP 3.0 are not there |
| Extractable | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| Fresh | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Group Link | N/A | N/A | ❌ | – | – | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| Initial Date | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Key Format Type | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Key Value Location | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Key Value Present | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Last Change Date | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Lease Time | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Link | ⚠️ | ⚠️ | N/A | 12/16 | 12/16 | – |  | The server's design: [K7](#k7-certify-needs-the-certificate-of-an-authority-of-the-client) Certify needs the certificate of an authority of the client |
| Name | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Never Extractable | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| NIST Key Type | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | Refused by the server ([checks](#check-16-nist-key-type)) |
| NIST Security Category | N/A | N/A | ✅ | – | – | 4/4 |  |  |
| Object Class | N/A | N/A | ✅ | – | – | 4/4 |  |  |
| Object Group | ✅ | ✅ | N/A | 8/8 | 8/8 | – |  |  |
| Object Type | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Opaque Data Type | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Original Creation Date | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| PKCS#12 Friendly Name | ❌ | ❌ | ❌ | 0/8 | 0/8 | 0/8 |  | Refused by the server ([checks](#check-16-pkcs12-friendly-name)) |
| Process Start Date | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Protect Stop Date | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Protection Level | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Protection Period | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Protection Storage Mask | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Quantum Safe | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Random Number Generator | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Revocation Reason | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Rotate Automatic | N/A | ❌ | ❌ | – | 0/4 | 0/4 |  | The server: [K2](#k2-attributes-of-rotation-and-what-depends-on-them) Attributes of rotation, and what depends on them |
| Rotate Date | N/A | ❌ | ❌ | – | 0/4 | 0/4 |  | The server: [K2](#k2-attributes-of-rotation-and-what-depends-on-them) Attributes of rotation, and what depends on them |
| Rotate Generation | N/A | ❌ | ❌ | – | 0/4 | 0/4 |  | The server: [K2](#k2-attributes-of-rotation-and-what-depends-on-them) Attributes of rotation, and what depends on them |
| Rotate Interval | N/A | ❌ | ❌ | – | 0/8 | 0/8 |  | The server: [K2](#k2-attributes-of-rotation-and-what-depends-on-them) Attributes of rotation, and what depends on them |
| Rotate Latest | N/A | ❌ | ❌ | – | 0/8 | 0/8 |  | The server: [K2](#k2-attributes-of-rotation-and-what-depends-on-them) Attributes of rotation, and what depends on them |
| Rotate Name | N/A | ❌ | ❌ | – | 0/12 | 0/12 |  | The server: [K2](#k2-attributes-of-rotation-and-what-depends-on-them) Attributes of rotation, and what depends on them |
| Rotate Offset | N/A | ❌ | ❌ | – | 0/8 | 0/8 |  | The server: [K2](#k2-attributes-of-rotation-and-what-depends-on-them) Attributes of rotation, and what depends on them |
| Sensitive | ✅ | ✅ | ✅ | 16/16 | 16/16 | 16/16 |  |  |
| Short Unique Identifier | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Sign Counter | N/A | N/A | ❌ | – | – | 0/4 |  | The server: [K3](#k3-the-counters-of-kmip-30-are-not-there) The counters of KMIP 3.0 are not there |
| Signature Verify Counter | N/A | N/A | ❌ | – | – | 0/4 |  | The server: [K3](#k3-the-counters-of-kmip-30-are-not-there) The counters of KMIP 3.0 are not there |
| State | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Unique Identifier | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Usage Limits | ✅ | ✅ | ✅ | 8/8 | 8/8 | 8/8 |  |  |
| Vendor Attribute | ✅ | ✅ | ✅ | 12/12 | 12/12 | 12/12 |  |  |
| X.509 Certificate Identifier | ⚠️ | ⚠️ | ⚠️ | 4/8 | 4/8 | 4/8 |  | The server's design: [K7](#k7-certify-needs-the-certificate-of-an-authority-of-the-client) Certify needs the certificate of an authority of the client |
| X.509 Certificate Issuer | ⚠️ | ⚠️ | ⚠️ | 4/8 | 4/8 | 4/8 |  | The server's design: [K7](#k7-certify-needs-the-certificate-of-an-authority-of-the-client) Certify needs the certificate of an authority of the client |
| X.509 Certificate Subject | ⚠️ | ⚠️ | ⚠️ | 4/8 | 4/8 | 4/8 |  | The server's design: [K7](#k7-certify-needs-the-certificate-of-an-authority-of-the-client) Certify needs the certificate of an authority of the client |

## 17. What each KMIP version defines

| Rule | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Query Operations: only operations of the version | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Query Objects: only object types of the version | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Get Attributes: every attribute as the version defines it | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Links: Link (2.0, 2.1), an attribute for each type (3.0) | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Groups: Object Group (2.0, 2.1), Group Link (3.0) | ✅ | ✅ | ❌ | 4/4 | 4/4 | 0/4 |  | The server's design: [K8](#k8-users-groups-and-credentials-need-an-administrator) Users, groups and credentials need an administrator |
| Unique Identifier: a Name Reference (3.0) | N/A | N/A | ✅ | – | – | 4/4 |  |  |

## 18. Changing keys and algorithms: what the server does by itself

| Behaviour | Measured 2.0 | Measured 2.1 | Measured 3.0 | Passed 2.0 | Passed 2.1 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| Re-key: the Name moves to the new key | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Re-key: the old key still decrypts | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Re-key: a new Cryptographic Length | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Locate by Name and State: the key in use after Re-key | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Locate by Rotate Name and Rotate Latest | N/A | ❌ | ❌ | – | 0/4 | 0/4 |  | The server: [K2](#k2-attributes-of-rotation-and-what-depends-on-them) Attributes of rotation, and what depends on them |
| Batch: Decrypt with Ephemeral, then Encrypt of its output | ❌ | ❌ | ❌ | 0/4 | 0/4 | 0/4 |  | The server: [K6](#k6-ephemeral-is-not-read) Ephemeral is not read |
| Replacement links written by the client | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Rotate Automatic: a short interval rotates the key | N/A | ❌ | ❌ | – | 0/4 | 0/4 |  | The server: [K2](#k2-attributes-of-rotation-and-what-depends-on-them) Attributes of rotation, and what depends on them |
| Quantum Safe: AES-128 for 13 years is refused (QS-M-2) | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Opaque Object: Last Change Date follows a change | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Protect Stop Date: past it, Encrypt is refused | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Set Constraints: a Create outside them is refused | · | · | · | – | – | – |  |  |
| Application Specific Information: two instances in one Create | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Application Specific Information: 1024 characters of Application Data | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Application Specific Information: in the common attributes of Create Key Pair | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Application Specific Information: kept by Register | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |
| Application Specific Information: Re-key gives it to the new key | ✅ | ✅ | ✅ | 4/4 | 4/4 | 4/4 |  |  |

<!-- End of the tables of the report. -->

## The differences

- Server: `localhost/keytend-kmip-server:0.10.0-rc.1`, from the archive of its release (source commit `3f075e0`).
- Client: a build of KMIPKit 1.6.1, before its release, on 2026-12-30.
- Claims: none. Its support matrix is written from its own answers to *Query*, which the verification reads too.
- Standard: the OASIS *KMIP Specification* and *KMIP Profiles* 2.0, 2.1 and 3.0 (Committee Specification Draft 02).

### K1. The default format of Get is the format of Register

*Whose:* the server. *Rows:* 7 RSA Private Key: PKCS#1; 7 RSA Public Key: PKCS#1; 7 EC Private Key: Transparent EC Private Key; 7 EC Public Key: Transparent EC Public Key.

The checks register a key in PKCS#8 or X.509 and *Get* it without a *Key Format Type*. The server returns the format it was registered in. KMIP 2.1 §4.26 (Table 81) gives a default for each object, PKCS#1 for RSA keys and the transparent structures for EC keys, that "SHALL be produced by KMIP servers"; §6.1.19 only says that the server SHALL be able to return the registered format, so this reading is open to doubt. PQCToday (P26) and ESKM (E8) do the same. *Get* that asks for a format is answered in it.

### K2. Attributes of rotation, and what depends on them

*Whose:* the server. *Rows:* 16 Rotate Automatic; 16 Rotate Date; 16 Rotate Generation; 16 Rotate Interval; 16 Rotate Latest; 16 Rotate Name; 16 Rotate Offset; 18 Locate by Rotate Name and Rotate Latest; 18 Rotate Automatic: a short interval rotates the key.

*Create* with one of them is refused (*Feature Not Supported*, "Attribute is not supported"), and after a *Re-key* neither key has *Rotate Date*, *Rotate Generation* or *Rotate Latest*. KMIP 2.1 defines them in §4.48 to §4.54.

### K3. The counters of KMIP 3.0 are not there

*Whose:* the server. *Rows:* 16 Certify Counter; 16 Decrypt Counter; 16 Encrypt Counter; 16 Sign Counter; 16 Signature Verify Counter.

*Get Attributes* does not return them. KMIP 3.0 says of *Encrypt Counter* that it SHALL always have a value (Table 80), and the same of the others.

### K4. Deactivate refuses a Deactivation Reason

*Whose:* the server. *Rows:* 16 Deactivation Reason; 15 Wrapped for a cloud (RSA-OAEP, then RFC 5649).

*Deactivate* with a *Deactivation Reason* is refused: *Feature Not Supported*, "Request contains an unsupported field". It is an optional field of the request (KMIP 3.0 §6.1.14, Table 293). Without it the operation works. In KMIP 3.0 this also stops what KMIPKit does with a reason: retiring an object, `kmipkit key revoke` and `kmipkit key retire`, and taking a key to a cloud, which retires the key it used once. In 2.0 and 2.1, where *Revoke* does it, they work.

### K5. Parameters that KMIP says are ignored when deriving with HMAC

*Whose:* the server. *Rows:* 14 HMAC, SHA-256.

*Derive Key* by HMAC with *Cryptographic Parameters* is refused (*Unsupported Cryptographic Parameters*). KMIP 2.1 §7.12: "If a key is derived using HMAC, then the attributes of the derivation key provide enough information about the PRF, and the Cryptographic Parameters are ignored".

### K6. Ephemeral is not read

*Whose:* the server. *Rows:* 18 Batch: Decrypt with Ephemeral, then Encrypt of its output.

A *Batch Item* with *Ephemeral* (KMIP 2.1, the table of the request batch item; an enumeration in 3.0 §11.21) is refused, *Feature Not Supported*. So the data of a key cannot be encrypted again inside the server without the program having the plaintext. The server does nothing with the data: it refuses before.

### K7. Certify needs the certificate of an authority of the client

*Whose:* the server's design. *Rows:* 1 Certify; 1 Re-certify; 1 Validate; 16 Certificate Attributes; 16 Certificate Length; 16 Certificate Type; 16 Digital Signature Algorithm; 16 Link; 16 X.509 Certificate Identifier; 16 X.509 Certificate Issuer; 16 X.509 Certificate Subject.

*Certify* of a certificate request is refused unless it has a *Certificate Link* to the certificate of an authority that the client owns in the server, and *Certify* without a request is not implemented (KMIP 2.1 §6.1.6 lets the client leave the request out and name the public key). The checks give no such link, so what comes after an issued certificate was not measured. The same attributes of a certificate that is registered pass.

### K8. Users, groups and credentials need an administrator

*Whose:* the server's design. *Rows:* 1 Create Credential; 1 Create Group; 1 Create User; 1 Login; 1 Logout; 4 User; 4 Group; 4 Password Credential; 4 Device Credential; 4 One Time Password Credential; 4 Hashed Password Credential; 16 Credential Link; 16 Group Link; 17 Groups: Object Group (2.0, 2.1), Group Link (3.0).

In KMIP 3.0 they are refused without a user name and password in the header, which must be those of an administrator of its file of users, and *Login* asks for a password too. The run of the tables sent none. With one (`--username`), over TTLV on TLS, *Login*, *Logout*, *Group Link* and *Locate* by group pass: 473 checks instead of 468. *Create User*, *Create Group* and *Create Credential* then answer with an identifier, and *Get Attributes* of it says *Object Not Found*, which its documentation says of these objects.

### K9. Unknown users are refused

*Whose:* the server's design. *Rows:* 5 Credential.

A *Username and Password* or a *Device* that the server does not know is refused, *Authentication Not Successful*, though the certificate is good. The checks send names of their own.

### K10. Only the groups of NIST for the exchange of keys

*Whose:* the server. *Rows:* 3 TLS 1.3 with X25519MLKEM768.

A client that offers only X25519MLKEM768 gets a handshake failure. Its documentation lists P-256, P-384 and P-521.

### K11. AES-CBC without a Padding Method

*Whose:* neither. *Rows:* 10 AES-CBC (PKCS#5 padding).

With no *Padding Method* and data that fills its blocks, the server does not pad. KMIP gives no default. A program says the *Padding Method*, and then it is right.

### K12. Maximum Response Size too small for any answer

*Whose:* neither. *Rows:* 2 Maximum Response Size.

With a *Maximum Response Size* of 64 bytes, where not even a refusal fits, the server closes the connection over TTLV on TLS, and answers HTTP 400 over HTTPS, as it documents. KMIP does not say what to do then. With the 256 bytes of the OASIS cases `MSGENC` it answers *Response Too Large*.

### K13. Deactivation Date after Revoke in KMIP 3.0

*Whose:* neither. *Rows:* 16 Deactivation Date.

In 3.0 *Revoke* puts the object in the state *Compromised* (§6.1.51), and the server sets no *Deactivation Date*. Table 98 names *Revoke* among what sets it; the text of the operation does not.

### K14. A wrapping key has to say its Cryptographic Parameters

*Whose:* not the server's: it follows KMIP.

*Get* and *Export* that say *Cryptographic Parameters* for the wrapping key are refused (*Invalid Field*, "Wrapping parameters do not match a stored instance") when the key has no such attribute. KMIP 2.1 §7.18: the server "SHALL verify that they match one of the instances of the Cryptographic Parameters attribute of the corresponding key", and "if the corresponding key does not have any Cryptographic Parameters attribute, or if no match is found, then an error is returned". **A program gives the wrapping key that attribute when it makes it**, or adds it. The checks do so, and AES Key Wrap, with and without padding, and RSA-OAEP pass. The server does not wrap with AES-GCM nor with RSA PKCS#1 v1.5.

### K15. Import asks for every attribute the object had

*Whose:* neither. *Rows:* 1 Import; 7 Private Key: PKCS#12; 15 AES Key Wrap (RFC 3394); 15 AES Key Wrap with Padding (RFC 5649).

*Import* is refused (*Invalid Field*, "Required imported attribute missing") without *State*, *Initial Date*, *Last Change Date*, *Fresh*, *Key Format Type* and others that a server sets itself. KMIP 2.1 §6.1.25: the request has "all the attributes to be assigned to the object", which "MUST be set to the supplied values rather than any server generated values"; it does not say which may be left out. What *Export* gives, whole, is imported again: `kmipkit object backup` and `kmipkit object restore` work in KMIP 2.1 and 3.0, over TTLV, JSON and XML.

### K16. Object Class in Register

*Whose:* the server.

In KMIP 3.0 *Register* with *Object Class* is refused, though it may be set by the client (3.0, Table 178). Moving a key to this server negotiates 3.0 and stops there; a server that is started without 3.0 takes it with *Register* ([the suites](#the-other-suites)).

### K17. Create Split Key in KMIP 3.0 asks for the polynomial

*Whose:* not the server's: it follows KMIP. *Rows:* 1 Create Split Key; 1 Join Split Key.

In 3.0, the methods over GF(2^8) and GF(2^16) are refused without a *Split Key Polynomial*. KMIP 3.0 §4.63: "Given variants of 283 and 285 the value must be specified to be interoperable between systems". XOR and the prime field pass, and in 2.0 and 2.1 all of them do.

### K18. Fields that a method of deriving does not use

*Whose:* neither. *Rows:* 14 NIST 800-108-C; 14 NIST 800-108-F; 14 NIST 800-108-DPI; 14 ENCRYPT.

The server refuses a *Derive Key* that has a field its method does not use, as an *Initialization Vector* for NIST 800-108-C, or a *Hashing Algorithm* for ENCRYPT. The checks send the same parameters for these methods.

### K19. An archived object answers nothing

*Whose:* neither. *Rows:* 16 Archive Date.

After *Archive*, *Get Attributes* is refused, *Object Archived*, until *Recover*. KMIP 2.1 leaves to the server what archiving is.

### K20. No lease before the object is active

*Whose:* neither. *Rows:* 1 Obtain Lease.

A *Pre-Active* key has no lease: *Permission Denied*. KMIP 2.1 §6.1.35: a server that decides not to give one SHALL answer with an error.

### K21. Two enumerations are not read by name in JSON and XML

*Whose:* the server.

`RotateNameType` in 2.1 (`UninterpretedTextString`, §11.51, as the OASIS case TC-REKEY-3-21 writes it) and `OTPDigest` in 3.0 (`HMAC_SHA1`, a value of *Cryptographic Algorithm*) are answered *Invalid Message*, "Malformed KMIP message", in a message of KMIP 1.4; in hexadecimal they are read. The Profiles (2.1 §5.4.1 and §5.5.1) allow both forms. Every other name that the checks write is read.

### K22. The Client Correlation Value comes back

*Whose:* the server.

Every answer has the *Client Correlation Value* of the request. KMIP 2.1 says of the operations of a client that it "is provided in the request" (Table 408), and the OASIS cases do not expect it in the answer, so that most of those that pass do so only the flexible way, which takes any correlation value.

### K23. A PGP Key needs its Digital Signature Algorithm

*Whose:* the server. *Rows:* 4 PGP Key.

*Register* of a public key of RFC 4880, with its *Cryptographic Algorithm*, *Cryptographic Length* and *Cryptographic Usage Mask*, is refused: *Invalid Field*, "PGP algorithm, length, usage mask and signature metadata are required". With the attribute *Digital Signature Algorithm* in the request it is taken. KMIP 2.1 §4.22: that attribute "SHALL be set by the server when the object is created or registered". *Create* of a *PGP Key* is not there.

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
        - every configuration: server refuses Adjust Attribute: Read Only Attribute: Attribute is read-only
- <a id="check-1-archive"></a>**Archive**
    - *a key*: pass. Sent: Create; Archive.
- <a id="check-1-cancel"></a>**Cancel**
    - *an unknown Asynchronous Correlation Value*: pass. Sent: Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
- <a id="check-1-certify"></a>**Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get of the certificate and of the public key; compare the subject and the key.
        - every configuration: server refuses Certify: Feature Not Supported: Certify without a Certificate Request is not supported
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; the subject and the public key are those of the request; verify the signature with the issuer's certificate.
        - every configuration: server refuses Certify: Feature Not Supported: Certify without a Certificate Request is not supported
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *a PKCS#10 certificate request, signed by an authority of the server*. Sent: Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject and the public key are those of the request.
        - every configuration: server refuses Certify a certificate request: Permission Denied: Certify requires a Certificate Link to a caller-owned issuing CA certificate
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
- <a id="check-1-check"></a>**Check**
    - *Cryptographic Usage Mask*: pass. Sent: Create (Encrypt\|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, or return a mask and no Unique Identifier).
        - noted: Check (Sign) refused with Incompatible Cryptographic Usage Mask
- <a id="check-1-create"></a>**Create**
    - *AES-256 symmetric key*: pass. Sent: Create (Symmetric Key, AES, 256, Encrypt\|Decrypt, Name); Get; Get Attributes (State).
- <a id="check-1-create-credential"></a>**Create Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: System Objects require a verified user credential in the request header
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: System Objects require a verified user credential in the request header
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: System Objects require a verified user credential in the request header
        - noted: the standard way: server refuses Create Credential: Invalid Message: Malformed KMIP message
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: System Objects require a verified user credential in the request header
    - *a certificate*. Sent: Create Credential (Certificate: X.509); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: System Objects require a verified user credential in the request header
- <a id="check-1-create-group"></a>**Create Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: System Objects require a verified user credential in the request header
- <a id="check-1-create-key-pair"></a>**Create Key Pair**
    - *RSA-2048*: pass. Sent: Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link).
- <a id="check-1-create-split-key"></a>**Create Split Key**
    - *a new key, XOR*: pass. Sent: Create Split Key (3 parts, threshold 3, XOR, AES-256); Get Attributes (Object Type) of each part.
    - *an existing key, XOR*: pass. Sent: Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); Get Attributes of each part (Object Type).
    - *a new key, Polynomial Sharing GF(2^8)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^8), AES-256); Get Attributes (Object Type) of each part.
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: server refuses Create Split Key: Invalid Field: Draft GF sharing requires Split Key Polynomial
    - *a new key, Polynomial Sharing GF(2^16)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^16), AES-256); Get Attributes (Object Type) of each part.
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: server refuses Create Split Key: Invalid Field: Draft GF sharing requires Split Key Polynomial
    - *a new key, Polynomial Sharing Prime Field*: pass. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing Prime Field, AES-256); Get Attributes (Object Type) of each part.
- <a id="check-1-create-user"></a>**Create User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: System Objects require a verified user credential in the request header
- <a id="check-1-deactivate"></a>**Deactivate**
    - *an Active key*. Sent: Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State).
        - KMIP 2.0, every transport: not in this version: Deactivate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- <a id="check-1-decapsulate"></a>**Decapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate; Decapsulate with the private key; Get both Secret Data, which must be two objects with the same secret.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate; Decapsulate with the private key; Get both Secret Data, which must be two objects with the same secret.
        - KMIP 2.0, every transport: not in this version: Decapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Decapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Encapsulate: Unsupported Cryptographic Parameters: Only ML-KEM is implemented
- <a id="check-1-decrypt"></a>**Decrypt**
    - *AES-256-GCM, encrypted here*: pass. Sent: Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag).
- <a id="check-1-delegated-login"></a>**Delegated Login**
    - *rights over one operation*: pass. Sent: Delegated Login (Rights: Operations [Get]).
- <a id="check-1-delete-attribute"></a>**Delete Attribute**
    - *by Attribute Reference*: pass. Sent: Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute Reference: Comment); Get Attributes.
    - *by Current Attribute*: pass. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute (Current Attribute: the second Name); Get Attributes.
- <a id="check-1-derive-key"></a>**Derive Key**
    - *PBKDF2 with HMAC-SHA256*: pass. Sent: Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL.
- <a id="check-1-destroy"></a>**Destroy**
    - *a Pre-Active key*: pass. Sent: Create; Get; Destroy; Get (must fail); Get Attributes (State).
        - noted: Get after Destroy: Object Destroyed
    - *an Active key is refused*: pass. Sent: Create; Activate; Destroy (must fail).
        - noted: refused with Permission Denied
        - noted: refused with Wrong Key Lifecycle State
- <a id="check-1-discover-versions"></a>**Discover Versions**
    - *without a list*: pass. Sent: Discover Versions with no Protocol Version.
        - noted: versions: 3.0, 2.1, 2.0, 1.4, 1.3, 1.2, 1.1, 1.0
    - *with the client's list*: pass. Sent: Discover Versions with Protocol Version 3.0, 2.1, 2.0.
- <a id="check-1-encapsulate"></a>**Encapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate with the public key (1088 bytes of Data); Get the new Secret Data.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
        - noted: 1088 bytes encapsulated
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate with the public key (256 bytes of Data); Get the new Secret Data.
        - KMIP 2.0, every transport: not in this version: Encapsulate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Encapsulate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Encapsulate: Unsupported Cryptographic Parameters: Only ML-KEM is implemented
- <a id="check-1-encrypt"></a>**Encrypt**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
- <a id="check-1-export"></a>**Export**
    - *a symmetric key with its attributes, as the library reads it*: pass. Sent: Register (AES-256); Activate; Export.
    - *a symmetric key with its attributes, accepting a Text String as Short Unique Identifier*: pass. Sent: Register (AES-256); Activate; Export.
- <a id="check-1-get"></a>**Get**
    - *a Deactivated key*: pass. Sent: Create; Activate; Revoke (Cessation of Operation), or Deactivate in KMIP 3.0; Get.
    - *a Compromised key*: pass. Sent: Create; Activate; Revoke (Key Compromise); Get.
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- <a id="check-1-get-attribute-list"></a>**Get Attribute List**
    - *a symmetric key*: pass. Sent: Create; Get Attribute List.
        - noted: attributes: Name, Original Creation Date, Random Number Generator, Lease Time, Digest, Fresh, Sensitive, Extractable, Always Sensitive, Never Extractable, Protection Storage Mask, Unique Identifier, Object Type, State, Initial Date, Last Change Date, Short Unique Identifier, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Key Format Type
        - noted: attributes: Name, Original Creation Date, Random Number Generator, Lease Time, Digest, Fresh, Sensitive, Extractable, Always Sensitive, Never Extractable, Protection Storage Mask, Unique Identifier, Object Type, State, Initial Date, Last Change Date, Short Unique Identifier, Object Class, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Key Format Type
- <a id="check-1-get-attributes"></a>**Get Attributes**
    - *named attributes*: pass. Sent: Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Name, Object Type).
    - *all attributes, as the library reads them*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Name, Original Creation Date, Random Number Generator, Lease Time, Digest, Fresh, Sensitive, Extractable, Always Sensitive, Never Extractable, Protection Storage Mask, Unique Identifier, Object Type, State, Initial Date, Last Change Date, Short Unique Identifier, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Key Format Type
        - noted: attributes: Name, Original Creation Date, Random Number Generator, Lease Time, Digest, Fresh, Sensitive, Extractable, Always Sensitive, Never Extractable, Protection Storage Mask, Unique Identifier, Object Type, State, Initial Date, Last Change Date, Short Unique Identifier, Object Class, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Key Format Type
    - *all attributes, accepting a Text String as Short Unique Identifier*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Name, Original Creation Date, Random Number Generator, Lease Time, Digest, Fresh, Sensitive, Extractable, Always Sensitive, Never Extractable, Protection Storage Mask, Unique Identifier, Object Type, State, Initial Date, Last Change Date, Short Unique Identifier, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Key Format Type
        - noted: attributes: Name, Original Creation Date, Random Number Generator, Lease Time, Digest, Fresh, Sensitive, Extractable, Always Sensitive, Never Extractable, Protection Storage Mask, Unique Identifier, Object Type, State, Initial Date, Last Change Date, Short Unique Identifier, Object Class, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Key Format Type
- <a id="check-1-get-constraints"></a>**Get Constraints**
    - *with no constraints set by the client*. Sent: Get Constraints.
        - KMIP 2.0, every transport: not in this version: Operation Get Constraints does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: pass
        - noted: 0 constraints of the server
- <a id="check-1-get-usage-allocation"></a>**Get Usage Allocation**
    - *a key with Usage Limits*: pass. Sent: Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10).
- <a id="check-1-hash"></a>**Hash**
    - *SHA-256*: pass. Sent: Hash (SHA-256); compare with OpenSSL.
- <a id="check-1-import"></a>**Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - every configuration: server refuses Import: Invalid Field: Required imported attribute missing
    - *Replace Existing*. Sent: Import (new identifier); Import again with Replace Existing and other material; Get.
        - every configuration: server refuses Import: Invalid Field: Required imported attribute missing
    - *a Deactivated key of another server, with its dates*. Sent: Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation Date; Alternative Name); Get Attributes.
        - every configuration: server refuses Import: Invalid Field: Required imported attribute missing
- <a id="check-1-interop"></a>**Interop**
    - *Begin*: pass. Sent: Interop (Begin, an identifier).
- <a id="check-1-join-split-key"></a>**Join Split Key**
    - *the threshold of the parts of an existing key, XOR*: pass. Sent: Register (AES-256); Create Split Key (of that key, 3 parts, threshold 3, XOR); Join Split Key (3 parts); Get; compare.
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^8)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^8)); Join Split Key (3 parts); Get; compare.
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: server refuses Create Split Key: Invalid Field: Draft GF sharing requires Split Key Polynomial
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: server refuses Create Split Key: Invalid Field: Draft GF sharing requires Split Key Polynomial
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*: pass. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
- <a id="check-1-locate"></a>**Locate**
    - *by Name*: pass. Sent: Create with a Name; Locate (Name).
    - *by several attributes*: pass. Sent: Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); Locate (Name and another value of each of the other three in turn, which must find nothing).
    - *Maximum Items and Offset Items*: pass. Sent: Create three keys with one Application Specific Information; Locate (the attribute) with Maximum Items 2, then Offset Items 2.
        - noted: Located Items: Some(3)
    - *without Maximum Items: the server's own limit, and Offset Items past it*: pass. Sent: Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate again with Offset Items.
        - noted: every object came back: 0
        - noted: every object came back: 4
        - noted: every object came back: 8
        - noted: every object came back: 12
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
    - *by Name, beside a key without it*: pass. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
    - *by NIST Key Type*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Feature Not Supported: Attribute is not supported
    - *by Object Group*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Object Group does not exist in KMIP 3.0
    - *by PKCS#12 Friendly Name*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Feature Not Supported: Attribute is not supported
    - *by Process Start Date*: pass. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Create another without it; Locate (the attribute).
    - *by Protect Stop Date*: pass. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Create another without it; Locate (the attribute).
    - *by Protection Level*: pass. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Create another without it; Locate (the attribute).
    - *by Protection Period*: pass. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Create another without it; Locate (the attribute).
    - *by Protection Storage Mask*: pass. Sent: Create (AES-256, Protection Storage Masks: Software, Hardware); Get Attributes (the attribute); Locate (the attribute); Locate (the other mask, which must not find it).
    - *by Quantum Safe*: pass. Sent: Create (AES-256, the attribute QuantumSafe(true)); Create another without it; Locate (the attribute).
    - *by Rotate Automatic*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Create: Feature Not Supported: Attribute is not supported
    - *by Rotate Interval*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Create: Feature Not Supported: Attribute is not supported
    - *by Rotate Name*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Add Attribute: Attribute Read Only: Attribute is read-only
        - noted: the Rotate Name is the Unique Identifier of the object: a rule of the server
        - noted: the standard way: server refuses Create: Feature Not Supported: Attribute is not supported
        - noted: the standard way: server refuses Create: Invalid Message: Malformed KMIP message
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Create: Feature Not Supported: Attribute is not supported
    - *by Sensitive*: pass. Sent: Create (AES-256, the attribute Sensitive(true)); Create another without it; Locate (the attribute).
    - *by Usage Limits*: pass. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Create another without it; Locate (the attribute).
    - *by Vendor Attribute*: pass. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: [AttributeValue: (hidden)] })); Create another without it; Locate (the attribute).
- <a id="check-1-log"></a>**Log**
    - *a message*: pass. Sent: Log with a Log Message.
- <a id="check-1-login"></a>**Login**
    - *a ticket that authenticates later requests*. Sent: Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); Create with the Ticket as the only Credential.
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: server refuses Login: Permission Denied: Login requires a password credential
        - noted: the server also does it without a Credential (it knows the client by its TLS certificate, or asks for none): that it reads the ticket is not proved
        - noted: ticket of 32 bytes
- <a id="check-1-logout"></a>**Logout**
    - *the ticket stops working*. Sent: Login; Create with the Ticket as the only Credential; Logout (Ticket); the same Create (must fail).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: server refuses Login: Permission Denied: Login requires a password credential
        - noted: after Logout the ticket is refused with Authentication Not Successful
- <a id="check-1-mac"></a>**MAC**
    - *HMAC-SHA256*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
- <a id="check-1-mac-verify"></a>**MAC Verify**
    - *HMAC-SHA256, computed here*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data).
- <a id="check-1-modify-attribute"></a>**Modify Attribute**
    - *a single-valued attribute*: pass. Sent: Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes.
    - *one instance of a multi-valued attribute*: pass. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute (Current Attribute: the first Name, New Attribute: a third Name); Get Attributes.
- <a id="check-1-notify"></a>**Notify**
    - *sent by the client*. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
        - every configuration: server refuses Notify: Operation Not Supported: Operation is not supported for this version
- <a id="check-1-obliterate"></a>**Obliterate**
    - *a Pre-Active key*. Sent: Create; Obliterate; Get Attributes (State), which must not find the object.
        - KMIP 2.0, every transport: not in this version: Obliterate does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Obliterate does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
        - noted: Get Attributes after Obliterate: Object Not Found
- <a id="check-1-obtain-lease"></a>**Obtain Lease**
    - *a key*. Sent: Create; Obtain Lease.
        - every configuration: server refuses Obtain Lease: Permission Denied: A Pre-Active object cannot receive a lease
- <a id="check-1-pkcs11"></a>**PKCS#11**
    - *C_Initialize*: pass. Sent: PKCS#11 (Function 1, C_Initialize).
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
    - *sent by the client*. Sent: Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request.
        - every configuration: server refuses Put: Operation Not Supported: Operation is not supported for this version
- <a id="check-1-query"></a>**Query**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Create, Create Key Pair, Register, Re-key, Derive Key, Certify, Re-certify, Locate, Check, Get, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Obtain Lease, Get Usage Allocation, Activate, Revoke, Destroy, Archive, Recover, Validate, Query, Cancel, Poll, Re-key Key Pair, Discover Versions, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, RNG Retrieve, RNG Seed, Hash, Create Split Key, Join Split Key, Import, Export, Log, Login, Logout, Delegated Login, Adjust Attribute, Set Attribute, Set Endpoint Role, PKCS#11, Interop
        - noted: object types: Certificate, Symmetric Key, Public Key, Private Key, Split Key, Secret Data, Opaque Object, PGP Key, Certificate Request
        - noted: vendor: Some("keytend-kmip-server")
        - noted: operations: Create, Create Key Pair, Register, Re-key, Derive Key, Certify, Re-certify, Locate, Check, Get, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Obtain Lease, Get Usage Allocation, Activate, Revoke, Destroy, Archive, Recover, Validate, Query, Cancel, Poll, Re-key Key Pair, Discover Versions, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, RNG Retrieve, RNG Seed, Hash, Create Split Key, Join Split Key, Import, Export, Log, Login, Logout, Delegated Login, Adjust Attribute, Set Attribute, Set Endpoint Role, PKCS#11, Interop, Set Defaults, Set Constraints, Get Constraints, Query Asynchronous Requests, Process, Ping
        - noted: operations: Create, Create Key Pair, Register, Re-key, Derive Key, Certify, Re-certify, Locate, Check, Get, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Obtain Lease, Get Usage Allocation, Activate, Revoke, Destroy, Archive, Recover, Validate, Query, Cancel, Poll, Re-key Key Pair, Discover Versions, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, RNG Retrieve, RNG Seed, Hash, Create Split Key, Join Split Key, Import, Export, Log, Login, Logout, Delegated Login, Adjust Attribute, Set Attribute, Set Endpoint Role, PKCS#11, Interop, Set Defaults, Set Constraints, Get Constraints, Query Asynchronous Requests, Process, Ping, Create Group, Obliterate, Create User, Create Credential, Deactivate, Encapsulate, Decapsulate
        - noted: object types: Certificate, Symmetric Key, Public Key, Private Key, Split Key, Secret Data, Opaque Object, PGP Key, Certificate Request, User, Group, Password Credential, Device Credential, One Time Password Credential, Hashed Password Credential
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
        - KMIP 3.0, every transport: server refuses Query: Feature Not Supported: Query function not supported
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
        - noted: Data Length in the response: 0
- <a id="check-1-re-provision"></a>**Re-Provision**
    - *never sent*. Sent: nothing.
        - every configuration: not run: it would make the credential of this run invalid
- <a id="check-1-re-certify"></a>**Re-certify**
    - *a certificate the server issued*. Sent: Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get (another certificate with the same subject and public key, or the request's); Get Attributes (Link).
        - every configuration: server refuses Certify a certificate request: Permission Denied: Certify requires a Certificate Link to a caller-owned issuing CA certificate
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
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
    - *a constraint every object of this suite satisfies, then those of before*. Sent: Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; Set Constraints (those of before, none or else empty); Get Constraints.
        - every configuration: not run: needs --server-settings
- <a id="check-1-set-defaults"></a>**Set Defaults**
    - *a default Cryptographic Length for symmetric keys*. Sent: Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (those of before, or none); Query (Query Defaults Information).
        - every configuration: not run: needs --server-settings
    - *Query Defaults Information returns them*. Sent: Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (those of before, or none); Query (Query Defaults Information).
        - every configuration: not run: needs --server-settings
- <a id="check-1-set-endpoint-role"></a>**Set Endpoint Role**
    - *the client asks to be the server*: pass. Sent: Set Endpoint Role (Server).
- <a id="check-1-sign"></a>**Sign**
    - *RSA-2048, RSASSA-PSS with SHA-256*: pass. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
- <a id="check-1-signature-verify"></a>**Signature Verify**
    - *RSA-2048, RSASSA-PSS with SHA-256, signed here*: pass. Sent: Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then altered data).
- <a id="check-1-validate"></a>**Validate**
    - *a certificate in the request*. Sent: Validate (Certificate: self-signed, made here, or else one the server issued); Validate of the same with its signature altered (must not be Valid).
        - every configuration: server refuses Certify a certificate request: Permission Denied: Certify requires a Certificate Link to a caller-owned issuing CA certificate
        - noted: Validity Indicator: Invalid
        - noted: the server does not hold valid a self-signed certificate it does not know, which KMIP leaves to its policy: the certificate sent is one the server issued, read with Get
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *a certificate on the server*. Sent: Certify; Validate (Unique Identifier); Get; Register the certificate with its signature altered; Validate (its Unique Identifier; must not be Valid).
        - every configuration: server refuses Certify a certificate request: Permission Denied: Certify requires a Certificate Link to a caller-owned issuing CA certificate
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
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
        - noted: the server's answer: Success
- <a id="check-2-asynchronous-indicator-mandatory"></a>**Asynchronous Indicator: Mandatory**
    - *on a Create*: pass. Sent: Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, Poll, whose answer must be that of the Create, and Locate (the Name).
        - noted: the server's answer: Operation Pending
- <a id="check-2-maximum-response-size"></a>**Maximum Response Size**
    - *on a Query*. Sent: Query (Query Operations) with a Maximum Response Size of 64 bytes, which no answer fits: it must be refused with Response Too Large.
        - KMIP 2.0 over TTLV/TLS; KMIP 2.1 over TTLV/TLS; KMIP 3.0 over TTLV/TLS: transport error at Query: KMIPKit: the other end closed the connection
        - KMIP 2.0 over TTLV/HTTPS and JSON/HTTPS and XML/HTTPS; KMIP 2.1 over TTLV/HTTPS and JSON/HTTPS and XML/HTTPS; KMIP 3.0 over TTLV/HTTPS and JSON/HTTPS and XML/HTTPS: transport error at Query: KMIPKit: the HTTPS exchange failed: the server answered 400 Bad Request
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
    - *the hybrid post-quantum group alone*. Sent: Query (Server Information), offering TLS 1.3 and the key exchange group X25519MLKEM768 only.
        - every configuration: transport error at connect as the check asks: KMIPKit: the TLS handshake failed: the other end refused it (ssl/tls alert handshake failure)
- <a id="check-3-ipv6"></a>**IPv6**
    - *an IPv6 address of the server*. Sent: Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has).
        - every configuration: not run: needs --ipv6-host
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
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - every configuration: server refuses Create: Feature Not Supported: Object type is not supported by this operation
- <a id="check-4-opaque-object"></a>**Opaque Object**
    - *Register and Get*: pass. Sent: Register (Opaque Object, a vendor Opaque Data Type); Get.
- <a id="check-4-pgp-key"></a>**PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - every configuration: server refuses Create: Feature Not Supported: Object type is not supported by this operation
    - *Register a key block made here*. Sent: Register (PGP Key, version 4, an ASCII-armored public key of RFC 4880); Get, which gives the same key.
        - every configuration: server refuses Register: Invalid Field: PGP algorithm, length, usage mask and signature metadata are required
- <a id="check-4-user"></a>**User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create User does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create User does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: System Objects require a verified user credential in the request header
- <a id="check-4-group"></a>**Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Group does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Group does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: System Objects require a verified user credential in the request header
- <a id="check-4-password-credential"></a>**Password Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: System Objects require a verified user credential in the request header
- <a id="check-4-device-credential"></a>**Device Credential**
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: System Objects require a verified user credential in the request header
- <a id="check-4-one-time-password-credential"></a>**One Time Password Credential**
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: System Objects require a verified user credential in the request header
        - noted: the standard way: server refuses Create Credential: Invalid Message: Malformed KMIP message
- <a id="check-4-hashed-password-credential"></a>**Hashed Password Credential**
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - KMIP 2.0, every transport: not in this version: Create Credential does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Create Credential does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: System Objects require a verified user credential in the request header
### Base objects

- <a id="check-5-attribute"></a>**Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
- <a id="check-5-credential"></a>**Credential**
    - *a ticket that authenticates later requests*. Sent: Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); Create with the Ticket as the only Credential.
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: server refuses Login: Permission Denied: Login requires a password credential
        - noted: the server also does it without a Credential (it knows the client by its TLS certificate, or asks for none): that it reads the ticket is not proved
        - noted: ticket of 32 bytes
    - *Username and Password in the request header*. Sent: Query with a Credential (Username and Password).
        - every configuration: server refuses Query: Authentication Not Successful: Authentication not successful
    - *Device in the request header*. Sent: Query with a Credential (Device: serial number, password, device, network, machine and media identifiers).
        - every configuration: server refuses Query: Authentication Not Successful: Authentication not successful
    - *none in the request header*: pass. Sent: Query (Server Information) without a Credential, even if --username gives one.
        - noted: no request of this run has a Credential (no --username)
- <a id="check-5-key-block"></a>**Key Block**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- <a id="check-5-key-value"></a>**Key Value**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- <a id="check-5-key-wrapping-data"></a>**Key Wrapping Data**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
- <a id="check-5-key-wrapping-specification"></a>**Key Wrapping Specification**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
- <a id="check-5-server-information"></a>**Server Information**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Create, Create Key Pair, Register, Re-key, Derive Key, Certify, Re-certify, Locate, Check, Get, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Obtain Lease, Get Usage Allocation, Activate, Revoke, Destroy, Archive, Recover, Validate, Query, Cancel, Poll, Re-key Key Pair, Discover Versions, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, RNG Retrieve, RNG Seed, Hash, Create Split Key, Join Split Key, Import, Export, Log, Login, Logout, Delegated Login, Adjust Attribute, Set Attribute, Set Endpoint Role, PKCS#11, Interop
        - noted: object types: Certificate, Symmetric Key, Public Key, Private Key, Split Key, Secret Data, Opaque Object, PGP Key, Certificate Request
        - noted: vendor: Some("keytend-kmip-server")
        - noted: operations: Create, Create Key Pair, Register, Re-key, Derive Key, Certify, Re-certify, Locate, Check, Get, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Obtain Lease, Get Usage Allocation, Activate, Revoke, Destroy, Archive, Recover, Validate, Query, Cancel, Poll, Re-key Key Pair, Discover Versions, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, RNG Retrieve, RNG Seed, Hash, Create Split Key, Join Split Key, Import, Export, Log, Login, Logout, Delegated Login, Adjust Attribute, Set Attribute, Set Endpoint Role, PKCS#11, Interop, Set Defaults, Set Constraints, Get Constraints, Query Asynchronous Requests, Process, Ping
        - noted: operations: Create, Create Key Pair, Register, Re-key, Derive Key, Certify, Re-certify, Locate, Check, Get, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Obtain Lease, Get Usage Allocation, Activate, Revoke, Destroy, Archive, Recover, Validate, Query, Cancel, Poll, Re-key Key Pair, Discover Versions, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, RNG Retrieve, RNG Seed, Hash, Create Split Key, Join Split Key, Import, Export, Log, Login, Logout, Delegated Login, Adjust Attribute, Set Attribute, Set Endpoint Role, PKCS#11, Interop, Set Defaults, Set Constraints, Get Constraints, Query Asynchronous Requests, Process, Ping, Create Group, Obliterate, Create User, Create Credential, Deactivate, Encapsulate, Decapsulate
        - noted: object types: Certificate, Symmetric Key, Public Key, Private Key, Split Key, Secret Data, Opaque Object, PGP Key, Certificate Request, User, Group, Password Credential, Device Credential, One Time Password Credential, Hashed Password Credential
- <a id="check-5-extension-information"></a>**Extension Information**
    - *returned by Query Extension List*. Sent: Query with Query Extension List.
        - every configuration: not run: the server offers no Extension Information
    - *returned by Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: not run: the server offers no Extension Information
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
    - *returned by Query Profiles*. Sent: Query with Query Profiles.
        - every configuration: not run: the server offers no Profile Information
- <a id="check-5-validation-information"></a>**Validation Information**
    - *returned by Query Validations*. Sent: Query with Query Validations.
        - every configuration: not run: the server offers no Validation Information
- <a id="check-5-capability-information"></a>**Capability Information**
    - *returned by Query Capabilities*: pass. Sent: Query with Query Capabilities.
- <a id="check-5-authenticated-encryption-additional-data"></a>**Authenticated Encryption Additional Data**
    - *AES-GCM with additional data*: pass. Sent: Register (AES-256); Encrypt (AES, GCM, Random IV, Additional Data); open with OpenSSL; Decrypt with the same Additional Data, then with other (must fail).
        - noted: Decrypt with other additional data: Cryptographic Failure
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
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA Public Key).
- <a id="check-6-dh-private-key"></a>**DH Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Key Format Type Not Supported: Unsupported key format
- <a id="check-6-dh-public-key"></a>**DH Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Key Format Type Not Supported: Unsupported key format
- <a id="check-6-ec-private-key"></a>**EC Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
    - *Get a key the server generated*: pass. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
- <a id="check-6-ec-public-key"></a>**EC Public Key**
    - *Get a key the server generated*: pass. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
### Key format types

- <a id="check-7-symmetric-key-raw"></a>**Symmetric Key: Raw**
    - *the default format of Get*: pass. Sent: Create (AES-256); Get without Key Format Type.
    - *Get and Export asking for the format*: pass. Sent: Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw).
- <a id="check-7-symmetric-key-transparent-symmetric-key"></a>**Symmetric Key: Transparent Symmetric Key**
    - *Register in this structure, Get in it and in Raw*: pass. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key Format Type Transparent Symmetric Key).
    - *Get a key the server generated*: pass. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
- <a id="check-7-symmetric-key-opaque"></a>**Symmetric Key: Opaque**
    - *Get asking for the format*. Sent: Create (AES-256); Get (Key Format Type Opaque).
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion is not supported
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
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, PKCS#1 RSAPublicKey); Get (X.509).
- <a id="check-7-rsa-public-key-pkcs8"></a>**RSA Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: not in this version: KMIP has PKCS#8 for private keys only (server refuses Get: Key Format Type Not Supported: Key format conversion is not supported)
        - noted: the standard way: server refuses Get: Key Format Type Not Supported: Key format conversion is not supported
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509).
        - every configuration: not in this version: KMIP has PKCS#8 for private keys only (server refuses Register: Key Format Type Not Supported: Unsupported key format)
        - noted: the standard way: server refuses Register: Key Format Type Not Supported: Unsupported key format
- <a id="check-7-rsa-public-key-transparent-rsa-public-key"></a>**RSA Public Key: Transparent RSA Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA Public Key).
    - *Get and Export asking for the format*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent RSA Public Key); Export (the same).
- <a id="check-7-rsa-public-key-x509"></a>**RSA Public Key: X.509**
    - *Get and Export asking for the format*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (the same).
- <a id="check-7-ec-private-key-transparent-ec-private-key"></a>**EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected Transparent EC Private Key
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type Transparent EC Private Key); Export (the same).
- <a id="check-7-ec-private-key-pkcs8"></a>**EC Private Key: PKCS#8**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (PKCS#8).
- <a id="check-7-ec-private-key-ecprivatekey"></a>**EC Private Key: ECPrivateKey**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type ECPrivateKey); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
- <a id="check-7-ec-public-key-transparent-ec-public-key"></a>**EC Public Key: Transparent EC Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected Transparent EC Public Key
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent EC Public Key); Export (the same).
- <a id="check-7-ec-public-key-pkcs8"></a>**EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: not in this version: KMIP has PKCS#8 for private keys only (server refuses Get: Key Format Type Not Supported: Unsupported EC key format for this version)
        - noted: the standard way: server refuses Get: Key Format Type Not Supported: Unsupported EC key format for this version
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509).
        - every configuration: not in this version: KMIP has PKCS#8 for private keys only (server refuses Register: Key Format Type Not Supported: Unsupported EC key format)
        - noted: the standard way: server refuses Register: Key Format Type Not Supported: Unsupported EC key format
- <a id="check-7-ec-public-key-x509"></a>**EC Public Key: X.509**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (the same).
- <a id="check-7-dsa-private-key-transparent-dsa-private-key"></a>**DSA Private Key: Transparent DSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
- <a id="check-7-dsa-public-key-transparent-dsa-public-key"></a>**DSA Public Key: Transparent DSA Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
- <a id="check-7-certificate-x509"></a>**Certificate: X.509**
    - *Register and Get*: pass. Sent: Register (Certificate, X.509 DER); Get.
    - *Signature Verify with a registered certificate*: pass. Sent: Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier (valid, then altered data).
- <a id="check-7-certificate-request-pkcs10"></a>**Certificate Request: PKCS#10**
    - *Register and Get*: pass. Sent: Register (Certificate Request, PKCS#10 DER); Get.
- <a id="check-7-private-key-pkcs12"></a>**Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link); Get of the certificate it links to, which must be the one of the archive.
        - every configuration: server refuses Import: Invalid Field: Required imported attribute missing
- <a id="check-7-ml-kem-private-key-seed-private-key"></a>**ML-KEM Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: Seed Private Key).
        - KMIP 2.0, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *registered*. Sent: Register (a private key of ML-KEM-768, Seed Private Key); Get (the same); if it does not leave the server, Encapsulate with its public key and Decapsulate with it.
        - KMIP 2.0, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- <a id="check-7-ml-kem-private-key-pkcs8"></a>**ML-KEM Private Key: PKCS#8**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: PKCS#8).
        - KMIP 2.0, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *registered*. Sent: Register (a private key of ML-KEM-768, PKCS#8); Get (the same); if it does not leave the server, Encapsulate with its public key and Decapsulate with it.
        - KMIP 2.0, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- <a id="check-7-ml-kem-public-key-x509"></a>**ML-KEM Public Key: X.509**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the public key (Key Format Type: X.509).
        - KMIP 2.0, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *registered*. Sent: Register (a public key of ML-KEM-768, X.509); Get (the same).
        - KMIP 2.0, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-KEM-768 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- <a id="check-7-ml-dsa-private-key-seed-private-key"></a>**ML-DSA Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-DSA-65); Get the private key (Key Format Type: Seed Private Key).
        - KMIP 2.0, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *registered*. Sent: Register (a private key of ML-DSA-65, Seed Private Key); Get (the same); if it does not leave the server, Sign with it and Signature Verify with its public key.
        - KMIP 2.0, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- <a id="check-7-ml-dsa-private-key-pkcs8"></a>**ML-DSA Private Key: PKCS#8**
    - *generated by the server*. Sent: Create Key Pair (ML-DSA-65); Get the private key (Key Format Type: PKCS#8).
        - KMIP 2.0, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *registered*. Sent: Register (a private key of ML-DSA-65, PKCS#8); Get (the same); if it does not leave the server, Sign with it and Signature Verify with its public key.
        - KMIP 2.0, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- <a id="check-7-ml-dsa-public-key-x509"></a>**ML-DSA Public Key: X.509**
    - *generated by the server*. Sent: Create Key Pair (ML-DSA-65); Get the public key (Key Format Type: X.509).
        - KMIP 2.0, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *registered*. Sent: Register (a public key of ML-DSA-65, X.509); Get (the same).
        - KMIP 2.0, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- <a id="check-7-key-compression-type-ec-public-key-type-uncompressed"></a>**Key Compression Type: EC Public Key Type Uncompressed**
    - *Get asking for it*: pass. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed).
- <a id="check-7-key-compression-type-ec-public-key-type-x962-compressed-prime"></a>**Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*: pass. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
### Algorithms: symmetric key generation (Create)

- <a id="check-8-aes-128"></a>**AES-128**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aes-192"></a>**AES-192**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 192); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aes-256"></a>**AES-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aes-512-for-xts"></a>**AES-512 (for XTS)**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: Unsupported symmetric algorithm or key length
- <a id="check-8-chacha20-256"></a>**ChaCha20-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, ChaCha20, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-chacha20-poly1305-256"></a>**ChaCha20-Poly1305-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-hmac-sha1"></a>**HMAC-SHA1**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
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
    - *Create and Get*: pass. Sent: Create (Symmetric Key, 3DES, 168); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-camellia-256"></a>**Camellia-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Camellia, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: Unsupported symmetric algorithm or key length
- <a id="check-8-aria-256"></a>**ARIA-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ARIA, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: Unsupported symmetric algorithm or key length
- <a id="check-8-sm4-128"></a>**SM4-128**
    - *Create and Get*. Sent: Create (Symmetric Key, SM4, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: Unsupported symmetric algorithm or key length
- <a id="check-8-twofish-256"></a>**Twofish-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Twofish, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: Unsupported symmetric algorithm or key length
- <a id="check-8-secret-data-create"></a>**Secret Data (Create)**
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - every configuration: server refuses Create: Feature Not Supported: Object type is not supported by this operation
### Algorithms: key pairs (Create Key Pair)

- <a id="check-9-rsa-1024"></a>**RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Field: RSA must be 2048, 3072 or 4096 bits
- <a id="check-9-rsa-2048"></a>**RSA-2048**
    - *RSA*: pass. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
- <a id="check-9-rsa-3072"></a>**RSA-3072**
    - *RSA*: pass. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 3072); Get the public key (PKCS#8); Get Attributes (Link).
- <a id="check-9-rsa-4096"></a>**RSA-4096**
    - *RSA*: pass. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 4096); Get the public key (PKCS#8); Get Attributes (Link).
- <a id="check-9-ec-p-192"></a>**EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Unsupported EC curve
- <a id="check-9-ec-p-224"></a>**EC P-224**
    - *EC*: pass. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
- <a id="check-9-ec-p-256"></a>**EC P-256**
    - *EC*: pass. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
    - *ECDSA*: pass. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
    - *ECDH*: pass. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
    - *EC, the curve implied by the length*: pass. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
- <a id="check-9-ec-p-384"></a>**EC P-384**
    - *EC*: pass. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
- <a id="check-9-ec-p-521"></a>**EC P-521**
    - *EC*: pass. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
- <a id="check-9-ec-secp256k1"></a>**EC secp256k1**
    - *EC*: pass. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
- <a id="check-9-ec-brainpoolp256r1"></a>**EC brainpoolP256r1**
    - *EC*: pass. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve BRAINPOOLP256R1); Get the public key (PKCS#8); Get Attributes (Link).
- <a id="check-9-x25519"></a>**X25519**
    - *ECDH with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Unsupported EC curve
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Unsupported EC curve
- <a id="check-9-x448"></a>**X448**
    - *ECDH with CURVE448*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Unsupported EC curve
- <a id="check-9-ed25519"></a>**Ed25519**
    - *Cryptographic Algorithm Ed25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Only RSA key pair generation is supported
    - *Cryptographic Algorithm Ed25519 with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Unsupported EC curve
- <a id="check-9-ed448"></a>**Ed448**
    - *Cryptographic Algorithm Ed448*. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Only RSA key pair generation is supported
- <a id="check-9-dsa-2048"></a>**DSA-2048**
    - *DSA*. Sent: Create Key Pair (Cryptographic Algorithm DSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Only RSA key pair generation is supported
- <a id="check-9-dh-2048"></a>**DH-2048**
    - *DH*. Sent: Create Key Pair (Cryptographic Algorithm DH, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Only RSA key pair generation is supported
- <a id="check-9-ml-kem-512"></a>**ML-KEM-512**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-512); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-512 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-512 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x00000039); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create Key Pair: Feature Not Supported: ML-KEM, ML-DSA and SLH-DSA are defined from KMIP 3.0
        - KMIP 3.0, every transport: pass
- <a id="check-9-ml-kem-768"></a>**ML-KEM-768**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create Key Pair: Feature Not Supported: ML-KEM, ML-DSA and SLH-DSA are defined from KMIP 3.0
        - KMIP 3.0, every transport: pass
- <a id="check-9-ml-kem-1024"></a>**ML-KEM-1024**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-1024); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-KEM-1024 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-KEM-1024 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003B); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create Key Pair: Feature Not Supported: ML-KEM, ML-DSA and SLH-DSA are defined from KMIP 3.0
        - KMIP 3.0, every transport: pass
- <a id="check-9-ml-dsa-44"></a>**ML-DSA-44**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-44); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-44 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-44 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003C); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create Key Pair: Feature Not Supported: ML-KEM, ML-DSA and SLH-DSA are defined from KMIP 3.0
        - KMIP 3.0, every transport: pass
- <a id="check-9-ml-dsa-65"></a>**ML-DSA-65**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create Key Pair: Feature Not Supported: ML-KEM, ML-DSA and SLH-DSA are defined from KMIP 3.0
        - KMIP 3.0, every transport: pass
- <a id="check-9-ml-dsa-87"></a>**ML-DSA-87**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-87); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-87 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-87 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003E); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create Key Pair: Feature Not Supported: ML-KEM, ML-DSA and SLH-DSA are defined from KMIP 3.0
        - KMIP 3.0, every transport: pass
- <a id="check-9-slh-dsa-sha2-128s"></a>**SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create Key Pair: Feature Not Supported: ML-KEM, ML-DSA and SLH-DSA are defined from KMIP 3.0
        - KMIP 3.0, every transport: pass
### Algorithms and modes: Encrypt and Decrypt

- <a id="check-10-aes-gcm"></a>**AES-GCM**
    - *AES-128*: pass. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-192*: pass. Sent: Register (AES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, without Tag Length*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (AES, GCM, IV/Counter/Nonce, Tag Length 16), which must work; Encrypt (another IV/Counter/Nonce, no Tag Length): it is refused, or the ciphertext and the tag are those OpenSSL computes.
        - noted: the server takes it, with a tag of 16 bytes
- <a id="check-10-aes-cbc-pkcs5-padding"></a>**AES-CBC (PKCS#5 padding)**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-128*: pass. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, no Padding Method: the server pads (the standard gives no default)*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: wrong result: the ciphertext (2e93860f4bddcc42…a79e5f308baeb73c (48 bytes)) is not the one OpenSSL computes (2e93860f4bddcc42…9b2fedb17afaa2eb (64 bytes))
- <a id="check-10-aes-cbc-no-padding"></a>**AES-CBC (no padding)**
    - *AES-256, Padding Method None*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method None, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-ecb"></a>**AES-ECB**
    - *AES-256, Padding Method None*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method None, IV/Counter/Nonce of 0 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, PKCS5*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method PKCS5, IV/Counter/Nonce of 0 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-ctr"></a>**AES-CTR**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CTR, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-cfb"></a>**AES-CFB**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-ofb"></a>**AES-OFB**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode OFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-ccm"></a>**AES-CCM**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: Unsupported block cipher mode
- <a id="check-10-aes-xts"></a>**AES-XTS**
    - *a 512-bit key*. Sent: Register (AES key of 512 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Register: Invalid Field: Unsupported symmetric algorithm or key length
    - *a 256-bit key*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: Unsupported block cipher mode
- <a id="check-10-aes-key-wrap-rfc-3394-as-a-mode-of-encrypt"></a>**AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: Unsupported block cipher mode
- <a id="check-10-aes-key-wrap-with-padding-rfc-5649-as-a-mode-of-encrypt"></a>**AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Feature Not Supported: Unsupported block cipher mode
- <a id="check-10-chacha20-poly1305"></a>**ChaCha20-Poly1305**
    - *a ChaCha20-Poly1305 key*: pass. Sent: Register (ChaCha20Poly1305 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Algorithm mismatch
- <a id="check-10-chacha20"></a>**ChaCha20**
    - *a 12-byte nonce (RFC 8439)*: pass. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *an 8-byte nonce (the original ChaCha20)*: pass. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-3des-cbc"></a>**3DES-CBC**
    - *a 192-bit key, PKCS5*: pass. Sent: Register (3DES key of 168 bits); Activate; Encrypt (Cryptographic Algorithm 3DES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-rsa-oaep"></a>**RSA-OAEP**
    - *Hashing Algorithm SHA-1*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-256*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-384*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-512*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *SHA-256, without Mask Generator Hashing Algorithm*: pass. Sent: The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256.
        - noted: without a Mask Generator Hashing Algorithm this server takes SHA-1
- <a id="check-10-rsa-pkcs1-v15"></a>**RSA PKCS#1 v1.5**
    - *Padding Method PKCS1 v1.5*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: Unsupported RSA parameters
### Algorithms: Sign and Signature Verify

- <a id="check-11-rsassa-pss-sha-256"></a>**RSASSA-PSS, SHA-256**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *without Mask Generator Hashing Algorithm*: pass. Sent: The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256.
        - noted: without a Mask Generator Hashing Algorithm this server takes SHA-1
- <a id="check-11-rsassa-pss-sha-384"></a>**RSASSA-PSS, SHA-384**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-rsassa-pss-sha-512"></a>**RSASSA-PSS, SHA-512**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-rsa-pkcs1-v15-sha-1"></a>**RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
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
        - every configuration: server refuses Sign: Invalid Field: ECDSA hashing algorithm required
- <a id="check-11-ecdsa-p-384-sha-384"></a>**ECDSA P-384, SHA-384**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm ECDSA with SHA384*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-ecdsa-p-521-sha-512"></a>**ECDSA P-521, SHA-512**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm ECDSA with SHA512*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-ecdsa-secp256k1-sha-256"></a>**ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*: pass. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-ed25519"></a>**Ed25519**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Only RSA key pair generation is supported
- <a id="check-11-ed448"></a>**Ed448**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Only RSA key pair generation is supported
- <a id="check-11-digested-data-rsassa-pss-sha-256"></a>**Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*: pass. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
- <a id="check-11-digested-data-rsa-pkcs1-v15-sha-256"></a>**Digested Data (RSA PKCS#1 v1.5, SHA-256)**
    - *the digest computed here*: pass. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL over the message; Signature Verify (Digested Data).
- <a id="check-11-digested-data-ecdsa-p-256-sha-256"></a>**Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*: pass. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
- <a id="check-11-ml-dsa-65"></a>**ML-DSA-65**
    - *by name*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
        - noted: a signature of 3309 bytes
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create Key Pair: Feature Not Supported: ML-KEM, ML-DSA and SLH-DSA are defined from KMIP 3.0
        - KMIP 3.0, every transport: pass
        - noted: a signature of 3309 bytes
    - *with a Context String*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context String (valid), then with another.
        - KMIP 2.0, every transport: not in this version: Context String does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Context String does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
- <a id="check-11-slh-dsa-sha2-128s"></a>**SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (SLH-DSA-SHA2-128s); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
        - noted: a signature of 7856 bytes
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (SLH-DSA-SHA2-128s); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Create Key Pair: Feature Not Supported: ML-KEM, ML-DSA and SLH-DSA are defined from KMIP 3.0
        - KMIP 3.0, every transport: pass
        - noted: a signature of 7856 bytes
### Algorithms: MAC and MAC Verify

- <a id="check-12-hmac-md5"></a>**HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- <a id="check-12-hmac-sha1"></a>**HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- <a id="check-12-hmac-sha224"></a>**HMAC-SHA224**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- <a id="check-12-hmac-sha256"></a>**HMAC-SHA256**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- <a id="check-12-hmac-sha384"></a>**HMAC-SHA384**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- <a id="check-12-hmac-sha512"></a>**HMAC-SHA512**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- <a id="check-12-hmac-sha3-224"></a>**HMAC-SHA3-224**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- <a id="check-12-hmac-sha3-256"></a>**HMAC-SHA3-256**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- <a id="check-12-hmac-sha3-384"></a>**HMAC-SHA3-384**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- <a id="check-12-hmac-sha3-512"></a>**HMAC-SHA3-512**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- <a id="check-12-aes-cmac"></a>**AES-CMAC**
    - *AES-128*: pass. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
    - *AES-192*: pass. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
    - *AES-256*: pass. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
### Algorithms: Hash

- <a id="check-13-md5"></a>**MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Feature Not Supported: Unsupported hash algorithm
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
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
- <a id="check-13-sha-512256"></a>**SHA-512/256**
    - *one request*: pass. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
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
        - every configuration: server refuses Hash: Feature Not Supported: Unsupported hash algorithm
### Algorithms: Derive Key

- <a id="check-14-pbkdf2-sha-1"></a>**PBKDF2, SHA-1**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- <a id="check-14-pbkdf2-sha-256"></a>**PBKDF2, SHA-256**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- <a id="check-14-pbkdf2-sha-512"></a>**PBKDF2, SHA-512**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- <a id="check-14-hkdf-sha-256"></a>**HKDF, SHA-256**
    - *with Salt and Derivation Data as info*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
- <a id="check-14-hkdf-sha-512"></a>**HKDF, SHA-512**
    - *with Salt and Derivation Data as info*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
- <a id="check-14-hash-sha-256"></a>**HASH, SHA-256**
    - *the hash of the base key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the first 16 bytes of SHA-256 of the key.
- <a id="check-14-hmac-sha-256"></a>**HMAC, SHA-256**
    - *HMAC of the Derivation Data under the base key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC.
        - every configuration: server refuses Derive Key: Unsupported Cryptographic Parameters: Unsupported derivation parameters
- <a id="check-14-encrypt"></a>**ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Feature Not Supported: Request contains an unsupported field
- <a id="check-14-nist-800-108-c"></a>**NIST 800-108-C**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Invalid Field: This derivation method does not use an IV
- <a id="check-14-nist-800-108-f"></a>**NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Feature Not Supported: Request contains an unsupported field
- <a id="check-14-nist-800-108-dpi"></a>**NIST 800-108-DPI**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Invalid Field: This derivation method does not use an IV
- <a id="check-14-asymmetric-key"></a>**Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare; the same from the first side with a third pair, which must give another key.
        - every configuration: server refuses Create Key Pair: Feature Not Supported: Unsupported EC curve
- <a id="check-14-aws-signature-version-4"></a>**AWS Signature Version 4**
    - *from an AES-256 key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, SHA-256, Derivation Data: a date, a region and a service; AES-128); Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key.
### Algorithms: key wrapping (Get, Export, Register, Import)

- <a id="check-15-aes-key-wrap-rfc-3394"></a>**AES Key Wrap (RFC 3394)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*: pass. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: server refuses Import: Invalid Field: Required imported attribute missing
- <a id="check-15-aes-key-wrap-with-padding-rfc-5649"></a>**AES Key Wrap with Padding (RFC 5649)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*: pass. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*: pass. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: server refuses Import: Invalid Field: Required imported attribute missing
- <a id="check-15-aes-gcm"></a>**AES-GCM**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Feature Not Supported: Request contains an unsupported field
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Export: Feature Not Supported: Request contains an unsupported field
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: server refuses Register: Feature Not Supported: Explicit wrapping IVs are not implemented
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: server refuses Import: Feature Not Supported: Explicit wrapping IVs are not implemented
- <a id="check-15-rsa-oaep"></a>**RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*: pass. Sent: Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
    - *Get wrapped (SHA-1); unwrap with OpenSSL*: pass. Sent: Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*: pass. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
- <a id="check-15-rsa-pkcs1-v15"></a>**RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Feature Not Supported: Unsupported RSA wrapping parameters
- <a id="check-15-wrapped-for-a-cloud-rsa-oaep-then-rfc-5649"></a>**Wrapped for a cloud (RSA-OAEP, then RFC 5649)**
    - *a private key, PKCS#8; unwrap with OpenSSL*. Sent: Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES Key Wrap with Padding); unwrap both with OpenSSL.
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: server refuses Wrap for a cloud: Feature Not Supported: Request contains an unsupported field
- <a id="check-15-encoding-option-ttlv-encoding"></a>**Encoding Option: TTLV Encoding**
    - *Get wrapped, Encoding Option TTLV Encoding*: pass. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV.
        - noted: the unwrapped data is a TTLV-encoded Key Value
    - *Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)*: pass. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV.
        - noted: Encoding Option in the response: None
        - noted: the unwrapped data is a TTLV-encoded Key Value
- <a id="check-15-wrapping-method-macsign"></a>**Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information, No Encoding); compare the key and the MAC with OpenSSL.
        - every configuration: server refuses Get: Feature Not Supported: Only Encrypt wrapping is implemented
### Attributes

- <a id="check-16-activation-date"></a>**Activation Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ActivationDate(4102444800)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *set by the server: Activation Date after Create (AES-256); Activate*: pass. Sent: Create (AES-256); Activate; Get Attributes (Activation Date).
        - noted: the server's value: ActivationDate(1798642370)
        - noted: the server's value: ActivationDate(1798642388)
        - noted: the server's value: ActivationDate(1798642406)
        - noted: the server's value: ActivationDate(1798642424)
        - noted: the server's value: ActivationDate(1798642442)
        - noted: the server's value: ActivationDate(1798642460)
        - noted: the server's value: ActivationDate(1798642479)
        - noted: the server's value: ActivationDate(1798642499)
        - noted: the server's value: ActivationDate(1798642519)
        - noted: the server's value: ActivationDate(1798642540)
        - noted: the server's value: ActivationDate(1798642563)
        - noted: the server's value: ActivationDate(1798642595)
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
    - *set by the server: Archive Date after Archive*. Sent: Create (AES-256); Archive; Get Attributes (Archive Date).
        - every configuration: server refuses Get Attributes: Object Archived: Object is archived; Recover is required
- <a id="check-16-certificate-attributes"></a>**Certificate Attributes**
    - *set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Subject CN).
        - noted: the server's value: CertificateSubjectCn("kmipkit-interop-attributes")
    - *set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Issuer CN).
        - noted: the server's value: CertificateIssuerCn("kmipkit-interop-attributes")
    - *set by the server: Certificate Subject CN after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Subject CN).
        - every configuration: server refuses Certify a certificate request: Permission Denied: Certify requires a Certificate Link to a caller-owned issuing CA certificate
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
- <a id="check-16-certificate-length"></a>**Certificate Length**
    - *set by the server: Certificate Length after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Length).
        - noted: the server's value: CertificateLength(810)
    - *set by the server: Certificate Length after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Length).
        - every configuration: server refuses Certify a certificate request: Permission Denied: Certify requires a Certificate Link to a caller-owned issuing CA certificate
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
- <a id="check-16-certificate-type"></a>**Certificate Type**
    - *set by the server: Certificate Type after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Type).
        - every configuration: server refuses Certify a certificate request: Permission Denied: Certify requires a Certificate Link to a caller-owned issuing CA certificate
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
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
        - noted: the server's value: CompromiseDate(1798642371)
        - noted: the server's value: CompromiseDate(1798642389)
        - noted: the server's value: CompromiseDate(1798642407)
        - noted: the server's value: CompromiseDate(1798642425)
        - noted: the server's value: CompromiseDate(1798642443)
        - noted: the server's value: CompromiseDate(1798642461)
        - noted: the server's value: CompromiseDate(1798642480)
        - noted: the server's value: CompromiseDate(1798642500)
        - noted: the server's value: CompromiseDate(1798642520)
        - noted: the server's value: CompromiseDate(1798642541)
        - noted: the server's value: CompromiseDate(1798642564)
        - noted: the server's value: CompromiseDate(1798642597)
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
        - KMIP 3.0, every transport: server refuses Create Credential: Permission Denied: System Objects require a verified user credential in the request header
- <a id="check-16-cryptographic-algorithm"></a>**Cryptographic Algorithm**
    - *set by the server: Cryptographic Algorithm after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Algorithm).
        - noted: the server's value: CryptographicAlgorithm(Aes)
- <a id="check-16-cryptographic-domain-parameters"></a>**Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*: pass. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - noted: the server's value: CryptographicDomainParameters(CryptographicDomainParameters { qlength: None, recommended_curve: Some(P256) })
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
    - *set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Deactivation Date).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: wrong result: Get Attributes does not return the attribute
        - noted: the server's value: DeactivationDate(1798642371)
        - noted: the server's value: DeactivationDate(1798642389)
        - noted: the server's value: DeactivationDate(1798642407)
        - noted: the server's value: DeactivationDate(1798642425)
        - noted: the server's value: DeactivationDate(1798642443)
        - noted: the server's value: DeactivationDate(1798642461)
        - noted: the server's value: DeactivationDate(1798642480)
        - noted: the server's value: DeactivationDate(1798642500)
- <a id="check-16-deactivation-reason"></a>**Deactivation Reason**
    - *set by the server: the one Deactivate gave*. Sent: Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason).
        - KMIP 2.0, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Deactivation Reason does not exist in KMIP 2.1
        - KMIP 3.0, every transport: server refuses Deactivate: Feature Not Supported: Request contains an unsupported field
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
        - noted: the server's value: DestroyDate(1798642371)
        - noted: the server's value: DestroyDate(1798642389)
        - noted: the server's value: DestroyDate(1798642407)
        - noted: the server's value: DestroyDate(1798642425)
        - noted: the server's value: DestroyDate(1798642443)
        - noted: the server's value: DestroyDate(1798642461)
        - noted: the server's value: DestroyDate(1798642480)
        - noted: the server's value: DestroyDate(1798642500)
        - noted: the server's value: DestroyDate(1798642520)
        - noted: the server's value: DestroyDate(1798642541)
        - noted: the server's value: DestroyDate(1798642564)
        - noted: the server's value: DestroyDate(1798642597)
- <a id="check-16-digest"></a>**Digest**
    - *set by the server: Digest after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Digest).
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([11, 233, 164, 68, 211, 127, 112, 47, 220, 7, 85, 67, 236, 6, 71, 203, 251, 125, 233, 169, 151, 149, 122, 84, 93, 239, 102, 41, 125, 51, 116, 26]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([59, 77, 75, 42, 250, 31, 155, 176, 105, 104, 59, 4, 219, 238, 222, 242, 246, 238, 79, 133, 129, 251, 126, 220, 35, 192, 188, 2, 173, 3, 246, 92]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([52, 74, 63, 140, 28, 94, 32, 74, 6, 220, 38, 89, 242, 43, 114, 182, 48, 172, 142, 121, 82, 113, 126, 110, 8, 82, 231, 186, 28, 65, 200, 233]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([167, 209, 4, 174, 197, 190, 78, 38, 179, 224, 16, 220, 121, 12, 41, 132, 144, 26, 246, 37, 7, 87, 127, 8, 237, 180, 94, 247, 132, 47, 106, 120]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([136, 60, 96, 109, 86, 207, 224, 61, 136, 54, 112, 156, 83, 73, 230, 77, 252, 228, 213, 97, 29, 220, 130, 144, 203, 206, 179, 67, 60, 118, 37, 65]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([9, 155, 239, 184, 145, 59, 202, 5, 41, 3, 182, 5, 182, 71, 248, 142, 188, 29, 146, 114, 41, 186, 89, 65, 193, 62, 38, 193, 28, 219, 223, 97]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([150, 135, 61, 122, 18, 21, 195, 185, 19, 88, 232, 181, 200, 188, 107, 148, 46, 151, 11, 77, 126, 149, 72, 189, 149, 205, 106, 73, 241, 33, 242, 249]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([27, 124, 121, 229, 18, 198, 252, 87, 70, 62, 231, 6, 236, 242, 212, 73, 112, 52, 71, 105, 98, 11, 135, 58, 212, 79, 113, 135, 89, 189, 110, 113]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([178, 183, 204, 145, 219, 3, 7, 236, 29, 146, 197, 69, 83, 220, 173, 197, 158, 107, 201, 48, 44, 229, 44, 201, 78, 160, 194, 117, 208, 143, 237, 41]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([62, 11, 21, 188, 84, 206, 128, 217, 156, 9, 48, 32, 123, 184, 187, 211, 148, 27, 33, 17, 206, 144, 91, 164, 173, 65, 46, 109, 177, 74, 95, 213]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([26, 129, 125, 12, 171, 201, 242, 184, 231, 220, 17, 97, 226, 189, 3, 221, 61, 185, 139, 213, 16, 125, 249, 203, 210, 208, 226, 253, 75, 44, 179, 192]), key_format_type: Some(Raw) })
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([68, 34, 177, 219, 187, 30, 164, 143, 147, 72, 149, 186, 16, 146, 155, 130, 251, 189, 204, 11, 59, 248, 58, 200, 172, 185, 189, 86, 228, 196, 36, 33]), key_format_type: Some(Raw) })
- <a id="check-16-digest-of-the-key-material"></a>**Digest: of the Key Material**
    - *AES-256*: pass. Sent: Create; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
    - *RSA-2048, the private key*: pass. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
    - *RSA-2048, the public key*: pass. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
    - *EC P-256, the private key*: pass. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
    - *EC P-256, the public key*: pass. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
- <a id="check-16-digital-signature-algorithm"></a>**Digital Signature Algorithm**
    - *set by the server: Digital Signature Algorithm after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Digital Signature Algorithm).
        - every configuration: server refuses Certify a certificate request: Permission Denied: Certify requires a Certificate Link to a caller-owned issuing CA certificate
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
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
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: System Objects require a verified user credential in the request header
- <a id="check-16-initial-date"></a>**Initial Date**
    - *set by the server: Initial Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Initial Date).
        - noted: the server's value: InitialDate(1798642371)
        - noted: the server's value: InitialDate(1798642389)
        - noted: the server's value: InitialDate(1798642407)
        - noted: the server's value: InitialDate(1798642425)
        - noted: the server's value: InitialDate(1798642443)
        - noted: the server's value: InitialDate(1798642461)
        - noted: the server's value: InitialDate(1798642480)
        - noted: the server's value: InitialDate(1798642500)
        - noted: the server's value: InitialDate(1798642520)
        - noted: the server's value: InitialDate(1798642541)
        - noted: the server's value: InitialDate(1798642564)
        - noted: the server's value: InitialDate(1798642597)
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
        - noted: the server's value: LastChangeDate(1798642371)
        - noted: the server's value: LastChangeDate(1798642389)
        - noted: the server's value: LastChangeDate(1798642407)
        - noted: the server's value: LastChangeDate(1798642425)
        - noted: the server's value: LastChangeDate(1798642443)
        - noted: the server's value: LastChangeDate(1798642461)
        - noted: the server's value: LastChangeDate(1798642480)
        - noted: the server's value: LastChangeDate(1798642500)
        - noted: the server's value: LastChangeDate(1798642520)
        - noted: the server's value: LastChangeDate(1798642541)
        - noted: the server's value: LastChangeDate(1798642564)
        - noted: the server's value: LastChangeDate(1798642597)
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
        - KMIP 2.0, every transport; KMIP 2.1, every transport: server refuses Certify: Feature Not Supported: Certify without a Certificate Request is not supported
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: not in this version: Link does not exist in KMIP 3.0
        - noted: the server's value: Link(Link { link_type: PublicKeyLink, linked_object: Id("\<id\>") })
- <a id="check-16-name"></a>**Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-never-extractable"></a>**Never Extractable**
    - *set by the server: Never Extractable after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Never Extractable).
        - noted: the server's value: NeverExtractable(false)
    - *true for a key created not extractable*: pass. Sent: Create (AES-256, Extractable false); Get Attributes (Never Extractable).
- <a id="check-16-nist-key-type"></a>**NIST Key Type**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Feature Not Supported: Attribute is not supported
- <a id="check-16-nist-security-category"></a>**NIST Security Category**
    - *3, for ML-DSA-65*. Sent: Create Key Pair (ML-DSA-65, NIST Security Category 3 for the private key); Get Attributes (NIST Security Category) of the private key.
        - KMIP 2.0, every transport: not in this version: NIST Security Category does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: NIST Security Category does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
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
    - *set by the server: Opaque Data Type after Register (Opaque Object)*: pass. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - noted: the server's value: OpaqueDataType(2147483649)
- <a id="check-16-original-creation-date"></a>**Original Creation Date**
    - *set by the server: Original Creation Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Original Creation Date).
        - noted: the server's value: OriginalCreationDate(1798642371)
        - noted: the server's value: OriginalCreationDate(1798642389)
        - noted: the server's value: OriginalCreationDate(1798642407)
        - noted: the server's value: OriginalCreationDate(1798642425)
        - noted: the server's value: OriginalCreationDate(1798642443)
        - noted: the server's value: OriginalCreationDate(1798642461)
        - noted: the server's value: OriginalCreationDate(1798642480)
        - noted: the server's value: OriginalCreationDate(1798642500)
        - noted: the server's value: OriginalCreationDate(1798642520)
        - noted: the server's value: OriginalCreationDate(1798642541)
        - noted: the server's value: OriginalCreationDate(1798642564)
        - noted: the server's value: OriginalCreationDate(1798642597)
- <a id="check-16-pkcs12-friendly-name"></a>**PKCS#12 Friendly Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
        - every configuration: server refuses Create: Feature Not Supported: Attribute is not supported
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Pkcs12FriendlyName("kmipkit-interop-friendly")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Attribute Read Only: Attribute is read-only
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
    - *set with Create and read back*: pass. Sent: Create (AES-256, Protection Storage Masks: Software, Hardware); Get Attributes (the attribute).
- <a id="check-16-quantum-safe"></a>**Quantum Safe**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute QuantumSafe(true)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (QuantumSafe(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-random-number-generator"></a>**Random Number Generator**
    - *set by the server: Random Number Generator after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Random Number Generator).
        - noted: the server's value: RandomNumberGenerator(RngParameters { rng_algorithm: Unspecified, cryptographic_algorithm: None, cryptographic_length: None, hashing_algorithm: None, drbg_algorithm: None, recommended_curve: None, fips186_variation: None, prediction_resistance: None })
- <a id="check-16-revocation-reason"></a>**Revocation Reason**
    - *set by the server: Revocation Reason after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*: pass. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Revocation Reason).
        - noted: the server's value: RevocationReason(RevocationReason { code: KeyCompromise, message: Some("kmipkit interoperability test") })
- <a id="check-16-rotate-automatic"></a>**Rotate Automatic**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Create: Feature Not Supported: Attribute is not supported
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
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Create: Feature Not Supported: Attribute is not supported
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateInterval(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Interval does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Add Attribute: Attribute Read Only: Attribute is read-only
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
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Create: Feature Not Supported: Attribute is not supported
        - noted: the standard way: server refuses Create: Invalid Message: Malformed KMIP message
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Add Attribute: Attribute Read Only: Attribute is read-only
        - noted: the Rotate Name is the Unique Identifier of the object: a rule of the server
        - noted: the standard way: server refuses Add Attribute: Invalid Message: Malformed KMIP message
    - *written as a Text String, as KMIP 3.0 writes it*. Sent: Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand.
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Create: Feature Not Supported: Attribute is not supported
- <a id="check-16-rotate-offset"></a>**Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Create: Feature Not Supported: Attribute is not supported
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - KMIP 2.0, every transport: not in this version: Rotate Offset does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Add Attribute: Attribute Read Only: Attribute is read-only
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
        - noted: 32 bytes: "p\\u{14}-\&-E�/\\u{13}�w��\&��\\01�\\u{1f}��CI�\\u{19}�����"
        - noted: 32 bytes: "϶��s�f�\\u{13}���7즔���\\u{6}\\u{1e}-%�g\`^%��E"
        - noted: 32 bytes: "�5d�v����\\u{5}r��+��+\`:�\\u{3}��PczW����"
        - noted: 32 bytes: "��\\u{3}#j�\|[\\u{b}�R����a��ٺ�D\\u{2}���\\u{1d}�c�\&"
        - noted: 32 bytes: "��:+�\\u{12}��=���:�\\u{5}\\0�ut\\0�\\u{8}\\u{1d}��_\\u{10}�O�"
        - noted: 32 bytes: "i�\\u{c}L��G}T��G�Rg�\\u{15}B�p��\\t�E+�\\u{11}�}^"
        - noted: 32 bytes: "��\\u{c}�\\u{17}\\u{13}\\u{1b}y%4w:��\\u{e}�5�+�\\"\\u{5}����\\u{7}��"
        - noted: 32 bytes: "��oي\|��jZ���{5\\u{2}ul�\\u{e}ǩ\\u{18}�%�\\u{18}�3L�"
        - noted: 32 bytes: "\\u{2}c��ӆ�\\u{c}��zz\\tj��R}�0\\u{4}d8gS\\u{11}�@\\u{1a}I�"
        - noted: 32 bytes: "�ի�엇\\u{b}�gI�\\u{7f}�7\\"(�\\u{10}b\*�4\>���]�J�"
        - noted: 32 bytes: "a��D�\\u{4}.�\|�\\u{4}�;\<l�s\\\\C\\u{1c}p~�b��d3\\u{1e}�"
        - noted: 32 bytes: "\\u{f}{�?\\u{2}�~�X:�w(����F:է\\rԇ����N�\\\\"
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
        - noted: the server's value: State(DestroyedCompromised)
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
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: [AttributeValue: (hidden)] })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: [AttributeValue: (hidden)] })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-x509-certificate-identifier"></a>**X.509 Certificate Identifier**
    - *set by the server: X.509 Certificate Identifier after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Identifier).
        - every configuration: server refuses Certify a certificate request: Permission Denied: Certify requires a Certificate Link to a caller-owned issuing CA certificate
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Identifier).
        - noted: the server's value: X509CertificateIdentifier(X509CertificateIdentifier { issuer_distinguished_name: [48, 85, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 69, 83, 49, 33, 48, 31, 6, 3, 85, 4, 10, 12, 24, 75, 77, 73, 80, 75, 105, 116, 32, 105, 110, 116, 101, 114, 111, 112, 101, 114, 97, 98, 105, 108, 105, 116, 121, 49, 35, 48, 33, 6, 3, 85, 4, 3, 12, 26, 107, 109, 105, 112, 107, 105, 116, 45, 105, 110, 116, 101, 114, 111, 112, 45, 97, 116, 116, 114, 105, 98, 117, 116, 101, 115], certificate_serial_number: [2, 4, 18, 52, 86, 120] })
- <a id="check-16-x509-certificate-issuer"></a>**X.509 Certificate Issuer**
    - *set by the server: X.509 Certificate Issuer after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Issuer).
        - every configuration: server refuses Certify a certificate request: Permission Denied: Certify requires a Certificate Link to a caller-owned issuing CA certificate
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Issuer).
        - noted: the server's value: X509CertificateIssuer(X509CertificateIssuer { issuer_distinguished_name: [48, 85, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 69, 83, 49, 33, 48, 31, 6, 3, 85, 4, 10, 12, 24, 75, 77, 73, 80, 75, 105, 116, 32, 105, 110, 116, 101, 114, 111, 112, 101, 114, 97, 98, 105, 108, 105, 116, 121, 49, 35, 48, 33, 6, 3, 85, 4, 3, 12, 26, 107, 109, 105, 112, 107, 105, 116, 45, 105, 110, 116, 101, 114, 111, 112, 45, 97, 116, 116, 114, 105, 98, 117, 116, 101, 115], issuer_alternative_names: [] })
- <a id="check-16-x509-certificate-subject"></a>**X.509 Certificate Subject**
    - *set by the server: X.509 Certificate Subject after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Subject).
        - every configuration: server refuses Certify a certificate request: Permission Denied: Certify requires a Certificate Link to a caller-owned issuing CA certificate
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Subject).
        - noted: the server's value: X509CertificateSubject(X509CertificateSubject { subject_distinguished_name: [48, 85, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 69, 83, 49, 33, 48, 31, 6, 3, 85, 4, 10, 12, 24, 75, 77, 73, 80, 75, 105, 116, 32, 105, 110, 116, 101, 114, 111, 112, 101, 114, 97, 98, 105, 108, 105, 116, 121, 49, 35, 48, 33, 6, 3, 85, 4, 3, 12, 26, 107, 109, 105, 112, 107, 105, 116, 45, 105, 110, 116, 101, 114, 111, 112, 45, 97, 116, 116, 114, 105, 98, 117, 116, 101, 115], subject_alternative_names: [] })
### What each KMIP version defines

- <a id="check-17-query-operations-only-operations-of-the-version"></a>**Query Operations: only operations of the version**
    - *the answer in this version*: pass. Sent: Query (Query Operations).
        - noted: 50 operations listed
        - noted: 56 operations listed
        - noted: 63 operations listed
- <a id="check-17-query-objects-only-object-types-of-the-version"></a>**Query Objects: only object types of the version**
    - *the answer in this version*: pass. Sent: Query (Query Objects).
        - noted: 9 object types listed
        - noted: 15 object types listed
- <a id="check-17-get-attributes-every-attribute-as-the-version-defines-it"></a>**Get Attributes: every attribute as the version defines it**
    - *all those of a symmetric key*: pass. Sent: Create (AES-256); Get Attributes with no Attribute Reference.
        - noted: 21 attributes read
        - noted: 22 attributes read
- <a id="check-17-links-link-20-21-an-attribute-for-each-type-30"></a>**Links: Link (2.0, 2.1), an attribute for each type (3.0)**
    - *between the keys of a pair*: pass. Sent: Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other).
- <a id="check-17-groups-object-group-20-21-group-link-30"></a>**Groups: Object Group (2.0, 2.1), Group Link (3.0)**
    - *Locate finds the objects of a group*. Sent: Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group).
        - KMIP 2.0, every transport; KMIP 2.1, every transport: pass
        - KMIP 3.0, every transport: server refuses Create Group: Permission Denied: System Objects require a verified user credential in the request header
- <a id="check-17-unique-identifier-a-name-reference-30"></a>**Unique Identifier: a Name Reference (3.0)**
    - *Get of an object by its Name*. Sent: Create (AES-256, Name); Get (Unique Identifier: a Name Reference).
        - KMIP 2.0, every transport: not in this version: Name Reference does not exist in KMIP 2.0
        - KMIP 2.1, every transport: not in this version: Name Reference does not exist in KMIP 2.1
        - KMIP 3.0, every transport: pass
### Changing keys and algorithms: what the server does by itself

- <a id="check-18-re-key-the-name-moves-to-the-new-key"></a>**Re-key: the Name moves to the new key**
    - *an Active AES key with a Name*: pass. Sent: Create (with a Name); Activate; Re-key; Get Attributes (Name) of both.
        - noted: Names of the new key: ["\<name\>"]; of the old key: []
- <a id="check-18-re-key-the-old-key-still-decrypts"></a>**Re-key: the old key still decrypts**
    - *what it encrypted before*: pass. Sent: Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt with it.
        - noted: State of the old key after Re-key: Active
- <a id="check-18-re-key-a-new-cryptographic-length"></a>**Re-key: a new Cryptographic Length**
    - *AES-128 to AES-256*: pass. Sent: Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the new key.
- <a id="check-18-locate-by-name-and-state-the-key-in-use-after-re-key"></a>**Locate by Name and State: the key in use after Re-key**
    - *Name and State Active*: pass. Sent: Create (with a Name); Activate; Re-key; Locate (Name, State Active).
- <a id="check-18-locate-by-rotate-name-and-rotate-latest"></a>**Locate by Rotate Name and Rotate Latest**
    - *after Re-key*. Sent: Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; Re-key; Locate (Rotate Name, Rotate Latest true).
        - KMIP 2.0, every transport: not in this version: Rotate Name does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Create: Feature Not Supported: Attribute is not supported
        - noted: the standard way: server refuses Create: Invalid Message: Malformed KMIP message
- <a id="check-18-batch-decrypt-with-ephemeral-then-encrypt-of-its-output"></a>**Batch: Decrypt with Ephemeral, then Encrypt of its output**
    - *from one AES key to another*. Sent: Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the output of the Decrypt) with another; Decrypt with that one.
        - every configuration: server refuses Decrypt (Ephemeral): Feature Not Supported: Request contains an unsupported field
- <a id="check-18-replacement-links-written-by-the-client"></a>**Replacement links written by the client**
    - *Replacement Object and Replaced Object*: pass. Sent: Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: Replaced Object) to the second; Get Attributes (Link).
- <a id="check-18-rotate-automatic-a-short-interval-rotates-the-key"></a>**Rotate Automatic: a short interval rotates the key**
    - *Rotate Interval of 3 seconds, 4 seconds later*. Sent: Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; Get Attributes (Link: Replacement Object, Rotate Generation) of it and of each replacement.
        - KMIP 2.0, every transport: not in this version: Rotate Automatic does not exist in KMIP 2.0
        - KMIP 2.1, every transport; KMIP 3.0, every transport: server refuses Create: Feature Not Supported: Attribute is not supported
- <a id="check-18-quantum-safe-aes-128-for-13-years-is-refused-qs-m-2"></a>**Quantum Safe: AES-128 for 13 years is refused (QS-M-2)**
    - *Protection Level High, Protection Period 409968000 seconds, Quantum Safe true*: pass. Sent: Create (AES-128, Protection Level High, Protection Period 13 years), which must work; the same with Quantum Safe true: the test case QS-M-2 expects Operation Failed.
        - noted: refused: Some(GeneralFailure) Some("Object is not quantum safe for its Protection Level and Period")
- <a id="check-18-opaque-object-last-change-date-follows-a-change"></a>**Opaque Object: Last Change Date follows a change**
    - *a Name added*: pass. Sent: Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add Attribute (Name); Get Attributes (Last Change Date).
        - noted: Digest: present
        - noted: Last Change Date before: 1798642371; after: Some(1798642372)
        - noted: Last Change Date before: 1798642390; after: Some(1798642391)
        - noted: Last Change Date before: 1798642408; after: Some(1798642409)
        - noted: Last Change Date before: 1798642426; after: Some(1798642427)
        - noted: Last Change Date before: 1798642444; after: Some(1798642445)
        - noted: Last Change Date before: 1798642462; after: Some(1798642463)
        - noted: Last Change Date before: 1798642481; after: Some(1798642483)
        - noted: Last Change Date before: 1798642501; after: Some(1798642502)
        - noted: Last Change Date before: 1798642522; after: Some(1798642523)
        - noted: Last Change Date before: 1798642543; after: Some(1798642544)
        - noted: Last Change Date before: 1798642567; after: Some(1798642568)
        - noted: Last Change Date before: 1798642601; after: Some(1798642602)
- <a id="check-18-protect-stop-date-past-it-encrypt-is-refused"></a>**Protect Stop Date: past it, Encrypt is refused**
    - *5 seconds after Create, 7 seconds later*: pass. Sent: Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt.
        - noted: refused: Some(PermissionDenied) Some("Key usage dates forbid this operation")
        - noted: refused: Some(WrongKeyLifecycleState) Some("Key usage dates forbid this operation")
- <a id="check-18-set-constraints-a-create-outside-them-is-refused"></a>**Set Constraints: a Create outside them is refused**
    - *symmetric keys of 256 bits only*. Sent: Create (AES-128), which must work; Get Constraints; Set Constraints (Object Types: Symmetric Key; Attributes: Cryptographic Length 256); Create (AES-128); Create (AES-256); Set Constraints (those of before, none or else empty); Get Constraints.
        - every configuration: not run: needs --server-settings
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

<!-- End of the list of the report. -->
