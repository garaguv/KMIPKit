# PyKMIP 0.11.0

| | |
|---|---|
| Server | The server of [PyKMIP](https://github.com/OpenKMIP/PyKMIP) 0.11.0 (2026-09-09), from PyPI, on Python 3.12: a KMIP library in Python, Apache-2.0, with a server that keeps its objects in SQLite. Mutual TLS. |
| When | 2026-12-30, with a build of KMIPKit 1.6.1, before its release |
| KMIP versions | **2.0 only.** The server speaks 1.0 to 1.4 and 2.0, and KMIPKit 2.0, 2.1 and 3.0: 2.0 is the one that both have. |
| Transports and encodings | TTLV over TLS 1.2. The server offers no KMIP over HTTPS, JSON or XML, and no TLS 1.3. |
| Checks | 535 of the suite `kmip`. Another 81 are not in KMIP 2.0, and 12 were not run. |
| Pass | 118, all with the library as it is by default |
| Do not pass | 417. Most are operations, attributes and algorithms that the server does not have: it refuses them, and most of them in KMIP 1.0 ([K1](#k1-a-request-it-cannot-read-is-answered-in-kmip-10)). |

Below the tables: [the differences](#the-differences), each with whose it is; and
[every check](#every-check).

What works in KMIP 2.0: *Create* of symmetric keys, *Register* and *Get*
of keys, certificates, split keys and secret data, *Activate*, *Revoke*, *Destroy*, *Locate* by the attributes that the
server keeps, *Get Attribute List*, *Encrypt* and *Decrypt* with AES (GCM, CBC and ECB with padding,
CTR, CFB, OFB), *MAC* with HMAC, *Derive Key* with PBKDF2, several operations in one message, and
*Maximum Response Size*. RSA pairs are made, and sign with PKCS#1 v1.5.

## What a program has to set

- **The version, nothing**: with none, KMIPKit agrees on 2.0 with the server. Asked for 2.1 or 3.0 only, it
  ends with an error ([K1](#k1-a-request-it-cannot-read-is-answered-in-kmip-10)).
- **TLS, nothing**, if the server has `auth_suite=TLS1.2`. With its other value, `Basic`, it speaks
  TLS 1.0, and the handshake fails.
- **A client certificate** with *clientAuth* in its *Extended Key Usage*, and one *Common Name*, which
  is the user. The server can be told not to look at the first (`enable_tls_client_auth=False`).
- **A *Cryptographic Usage Mask* in every *Create* and *Create Key Pair***
  ([K20](#k20-create-asks-for-a-cryptographic-usage-mask)).
- **A *Padding Method*** in every *Encrypt* with CBC or ECB, and in every *Sign*: the *Digital Signature
  Algorithm* alone is refused.
- **In *Get Attributes*, one attribute that the object has for certain**, as *State*, or a short timeout
  ([K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them)).
- **With PyKMIP 0.10.0, no reuse of TLS sessions** (`disable_session_reuse()` of `TlsConfig` in
  Rust, `disable_tls_session_reuse` in C and Python; [configuration](../configuration.md)): over a connection that takes up the TLS session of an earlier one,
  that version answers no request, but as in K1. The second connection of a client is such a
  connection. 0.11.0 has it fixed.

Two more facts for a program: *Get* returns a key that is *Sensitive*
([K14](#k14-a-sensitive-key-is-given-in-the-clear)), and *Locate* by an attribute that the server does
not keep returns every object ([K25](#k25-locate-passes-over-an-attribute-that-the-object-does-not-have)).

## The other suites

The same day, in Rust:

| Suite | Pass | What does not |
|---|---:|---|
| `data` | 20 of 20 | |
| `client` | 18 of 18 | |
| `agility` | 6 of 24 | The policy of the checks fills in *Contact Information*, which the server does not keep (K3); the *Link* of a pair (K13); *Certify* (K2); an *Opaque Object* (K9) |
| `signing` | 1 of 13 | RS256 passes. PSS (K4), elliptic curves (K5) and *Digested Data* (K10) |
| `transfer` | 0 of 10 | RSA-OAEP (K4), elliptic curves (K5), and the *Alternative Name* that marks a key that was moved (K3) |
| `oasis` | 0 of 146 | Every case has a *Client Correlation Value*, which the server does not read (K11) |

`security` and `load` were not run.

## Its profile

Built in from 1.6.1 on, `profiles::pykmip("0.11.0")` ([profiles](../profiles.md#profiles)), and it sets nothing: the
server needs no setting. [`kmipkit-probe`](../probe.md) 1.6.1 measured it (run `997e8ead`, 2026-12-30), and
its profile has no settings. The negotiation of the version works: asked for 3.0 and for 2.1, the server
refuses, and it takes 2.0. The other settings are of JSON and XML, which the server does not offer. The product, its
version and its vendor were given by hand: the server says only its *Vendor Identification*, "PyKMIP 0.11.0 Software
Server". Of what departs from KMIP, the probe saw K17.

[Detection](../profiles.md#detecting-the-profile-of-a-server) does not suggest it, since the server does not say its
version in *Server Version*: the program names it.

## How it was run

[`verifications/servers/pykmip`](../../verifications/servers/pykmip/README.md) starts it: in a container without a
way out to the network, an empty database, its own certificate and a client certificate of a test
authority. Each language began with an empty server, and waited 2 seconds for an answer.

## What KMIPKit does against it, table by table

The summary and the tables of the last run. The column *Comment* says,
for each row that does not pass: whose it is (the server, the
verification, or neither, when KMIP allows both) and the difference that
explains it, below; "Refused by the server" when the server only refused
what it does not offer. Each comment links to
what explains it, and [every check](#every-check), at the end, has what was
sent and what came back.

<!-- The tables below are copied from the report by `cargo xtask server-pages`. -->

## Summary

A *check* is one thing tried in one configuration (KMIP version, transport and encoding). Its outcome is one of: **pass** (the server did it and the result was verified, with KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not pass that way, and passed with KMIPKit's options to adapt to a server turned on); **server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit could not write the request or read the response); **wrong result** (everything was exchanged, and the result is not what it must be); **not in this version** (KMIPKit says the request does not exist in that KMIP version, so nothing was sent); **transport error**; **not run** (it needs an option of the run or an operation of the server that is not there, and the report says which).

Each suite has its own result, of the checks that were tried: what was not run, or is not in a version of KMIP, is no failure and is in no total. The results of the suites are not added: each says something else.

Every check is tried **the standard way** first. If it does not pass, it is tried again, from the start, **the flexible way**: `EnumerationNames::Hexadecimal` (enumeration values written as numbers in JSON and XML, the other form the KMIP Profiles define), `MaskNames::Number` (masks written as their numbers instead of the names of their bits, the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read without the attributes that are not as KMIP defines them, which are kept apart). Passing either way counts as compatible, and the outcome says which; a check fails only if both ways fail, and then the outcome shown is that of the flexible way, the furthest the check got, with the standard way's failure as a note ("the standard way: ...") when it was another.

| Suite | Result | Pass | Flexible only | Fail | Not run |
|---|---:|---:|---:|---:|---:|
| `kmip` | 118 of 535 | 118 | 0 | 417 | 93 |

### `kmip` in each configuration

What KMIP defines, each thing tried by itself, in each version.

| Configuration | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Transport error | Not in this version | Not run |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2.0 TTLV/TLS | 118 | 0 | 367 | 0 | 12 | 38 | 81 | 12 |

A check that is the evidence for two tables (for example, *Query Server Information* for the operation *Query* and for the base object *Server Information*) is counted in both, and one of `post-quantum` also in the suite it is of.

### How to read the tables

- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did not; N/A KMIPKit does not send it in that version because the standard does not define it there; · nothing was tried, or it was not run and the list at the end says why. When the transports disagree the cell lists them.
- **Passed**: checks passed / checks run for that version, over every transport; in brackets, how many of them only the flexible way.
- **≠**: the transports disagree. Every ≠, 🔧, ❌ and ⚠️ is explained in the detail list at the end.

## 1. Operations by KMIP version

| Operation | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Activate | ✅ | 1/1 |  |  |
| Add Attribute | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Adjust Attribute | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Archive | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Cancel | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Certify | ❌ | 0/3 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Check | ❌ | 0/1 |  | Refused by the server ([checks](#check-1-check)) |
| Create | ✅ | 1/1 |  |  |
| Create Credential | N/A | – |  |  |
| Create Group | N/A | – |  |  |
| Create Key Pair | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Create Split Key | ❌ | 0/5 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Create User | N/A | – |  |  |
| Deactivate | N/A | – |  |  |
| Decapsulate | N/A | – |  |  |
| Decrypt | ✅ | 1/1 |  |  |
| Delegated Login | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Delete Attribute | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Derive Key | ✅ | 1/1 |  |  |
| Destroy | ✅ | 2/2 |  |  |
| Discover Versions | ✅ | 2/2 |  |  |
| Encapsulate | N/A | – |  |  |
| Encrypt | ✅ | 1/1 |  |  |
| Export | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Get | ✅ | 3/3 |  |  |
| Get Attribute List | ✅ | 1/1 |  |  |
| Get Attributes | ✅ | 3/3 |  |  |
| Get Constraints | N/A | – |  |  |
| Get Usage Allocation | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Hash | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Import | ❌ | 0/3 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Interop | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Join Split Key | ❌ | 0/4 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Locate | ⚠️ | 9/29 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read; The server: [K14](#k14-a-sensitive-key-is-given-in-the-clear) A sensitive key is given in the clear |
| Log | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Login | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Logout | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| MAC | ✅ | 1/1 |  |  |
| MAC Verify | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Modify Attribute | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Notify | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Obliterate | N/A | – |  |  |
| Obtain Lease | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| PKCS#11 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Ping | N/A | – |  |  |
| Poll | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Process | N/A | – |  |  |
| Put | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Query | ⚠️ | 11/12 |  | The server: [K17](#k17-query-says-less-than-there-is) Query says less than there is |
| Query Asynchronous Requests | N/A | – |  |  |
| RNG Retrieve | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| RNG Seed | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Re-Provision | · | – |  |  |
| Re-certify | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Re-key | ❌ | 0/2 |  | Refused by the server ([checks](#check-1-re-key)) |
| Re-key Key Pair | ❌ | 0/1 |  | Refused by the server ([checks](#check-1-re-key-key-pair)) |
| Recover | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Register | ⚠️ | 1/2 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Revoke | ✅ | 2/2 |  |  |
| Set Attribute | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Set Constraints | · | – |  |  |
| Set Defaults | · | – |  |  |
| Set Endpoint Role | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Sign | ❌ | 0/1 |  | The server: [K4](#k4-cryptographic-parameters-of-kmip-14-and-later) Cryptographic Parameters of KMIP 1.4 and later |
| Signature Verify | ❌ | 0/1 |  | The server: [K4](#k4-cryptographic-parameters-of-kmip-14-and-later) Cryptographic Parameters of KMIP 1.4 and later |
| Validate | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |

## 2. Messages: batches and the Asynchronous Indicator

| Feature | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Batch: several operations in one message | ✅ | 1/1 |  |  |
| Batch: ID Placeholder | ❌ | 0/2 |  | The server: [K12](#k12-the-id-placeholder-in-a-batch) The ID Placeholder in a batch |
| Batch Error Continuation Option: Stop (and the default) | ✅ | 2/2 |  |  |
| Batch Error Continuation Option: Continue | ✅ | 1/1 |  |  |
| Batch Error Continuation Option: Undo | ❌ | 0/1 |  | The server: [K19](#k19-undo-is-refused) Undo is refused |
| Asynchronous Indicator: Prohibited | ❌ | 0/1 |  | The server: [K11](#k11-fields-of-the-header-and-message-extension) Fields of the header, and Message Extension |
| Asynchronous Indicator: Optional | ❌ | 0/1 |  | The server: [K11](#k11-fields-of-the-header-and-message-extension) Fields of the header, and Message Extension |
| Asynchronous Indicator: Mandatory | ❌ | 0/1 |  | The server: [K11](#k11-fields-of-the-header-and-message-extension) Fields of the header, and Message Extension |
| Maximum Response Size | ✅ | 1/1 |  |  |
| Client Correlation Value | ❌ | 0/1 |  | The server: [K11](#k11-fields-of-the-header-and-message-extension) Fields of the header, and Message Extension |
| Message Extension | ✅ | 2/2 |  |  |

## 3. Connection: TLS and the network

| Connection | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| TLS 1.2 | ✅ | 1/1 |  |  |
| TLS 1.3 | ❌ | 0/1 |  | The server's design: [K18](#k18-tls-12-only) TLS 1.2 only |
| TLS 1.3 with X25519MLKEM768 | ❌ | 0/1 |  | The server's design: [K18](#k18-tls-12-only) TLS 1.2 only |
| IPv6 | · | – |  |  |

## 4. Managed objects

| Managed object | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Certificate | ✅ | 1/1 |  |  |
| Certificate Request | ❌ | 0/1 |  | The server: [K9](#k9-objects-it-does-not-register) Objects it does not register |
| Symmetric Key | ✅ | 2/2 |  |  |
| Public Key | ✅ | 2/2 |  |  |
| Private Key | ✅ | 2/2 |  |  |
| Split Key | ⚠️ | 1/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Secret Data | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-4-secret-data)) |
| Opaque Object | ❌ | 0/1 |  | The server: [K9](#k9-objects-it-does-not-register) Objects it does not register |
| PGP Key | ❌ | 0/2 |  | The server: [K9](#k9-objects-it-does-not-register) Objects it does not register |
| User | N/A | – |  |  |
| Group | N/A | – |  |  |
| Password Credential | N/A | – |  |  |
| Device Credential | N/A | – |  |  |
| One Time Password Credential | N/A | – |  |  |
| Hashed Password Credential | N/A | – |  |  |

## 5. Base objects

| Base object | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Attribute | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Credential | ⚠️ | 3/4 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Key Block | ✅ | 1/1 |  |  |
| Key Value | ✅ | 1/1 |  |  |
| Key Wrapping Data | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Key Wrapping Specification | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Server Information | ❌ | 0/1 |  | The server: [K17](#k17-query-says-less-than-there-is) Query says less than there is |
| Extension Information | · | – |  |  |
| Data | ✅ | 1/1 |  |  |
| Data Length | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Signature Data | ❌ | 0/1 |  | The server: [K4](#k4-cryptographic-parameters-of-kmip-14-and-later) Cryptographic Parameters of KMIP 1.4 and later |
| MAC Data | ✅ | 1/1 |  |  |
| Nonce | ✅ | 1/1 |  |  |
| Correlation Value | ❌ | 0/3 |  | The server: [K10](#k10-data-in-parts-and-digested-data) Data in parts, and Digested Data |
| Init Indicator | ❌ | 0/3 |  | The server: [K10](#k10-data-in-parts-and-digested-data) Data in parts, and Digested Data |
| Final Indicator | ❌ | 0/3 |  | The server: [K10](#k10-data-in-parts-and-digested-data) Data in parts, and Digested Data |
| RNG Parameters | · | – |  |  |
| Profile Information | · | – |  |  |
| Validation Information | · | – |  |  |
| Capability Information | · | – |  |  |
| Authenticated Encryption Additional Data | ✅ | 1/1 |  |  |
| Authenticated Encryption Tag | ✅ | 1/1 |  |  |

## 6. Transparent key structures

| Structure | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Symmetric Key | ❌ | 0/2 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| DSA Private Key | ❌ | 0/1 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| DSA Public Key | ❌ | 0/1 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| RSA Private Key | ❌ | 0/2 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| RSA Public Key | ❌ | 0/2 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| DH Private Key | ❌ | 0/1 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| DH Public Key | ❌ | 0/1 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| EC Private Key | ❌ | 0/2 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair; The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| EC Public Key | ❌ | 0/2 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair; The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |

## 7. Key format types

| Object: Key Format Type | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Symmetric Key: Raw | ⚠️ | 1/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Symmetric Key: Transparent Symmetric Key | ❌ | 0/2 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| Symmetric Key: Opaque | ❌ | 0/1 |  | Refused by the server ([checks](#check-7-symmetric-key-opaque)) |
| Secret Data: Raw | ❌ | 0/1 |  | The server: [K16](#k16-the-default-format-of-get) The default format of Get |
| Secret Data: Opaque | ✅ | 1/1 |  |  |
| RSA Private Key: PKCS#1 | ❌ | 0/3 |  | The server: [K16](#k16-the-default-format-of-get) The default format of Get |
| RSA Private Key: PKCS#8 | ⚠️ | 1/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| RSA Private Key: Transparent RSA Private Key | ❌ | 0/2 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| RSA Public Key: PKCS#1 | ⚠️ | 1/3 |  | The server: [K16](#k16-the-default-format-of-get) The default format of Get |
| RSA Public Key: PKCS#8 | N/A | – |  |  |
| RSA Public Key: Transparent RSA Public Key | ❌ | 0/2 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| RSA Public Key: X.509 | ⚠️ | 1/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| EC Private Key: Transparent EC Private Key | ❌ | 0/3 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read; The server: [K16](#k16-the-default-format-of-get) The default format of Get |
| EC Private Key: PKCS#8 | ⚠️ | 1/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| EC Private Key: ECPrivateKey | ❌ | 0/2 |  | Refused by the server ([checks](#check-7-ec-private-key-ecprivatekey)) |
| EC Public Key: Transparent EC Public Key | ❌ | 0/3 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read; The server: [K16](#k16-the-default-format-of-get) The default format of Get |
| EC Public Key: PKCS#8 | N/A | – |  |  |
| EC Public Key: X.509 | ⚠️ | 1/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| DSA Private Key: Transparent DSA Private Key | ❌ | 0/1 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| DSA Public Key: Transparent DSA Public Key | ❌ | 0/1 |  | The server: [K8](#k8-transparent-key-structures-are-not-read) Transparent key structures are not read |
| Certificate: X.509 | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-7-certificate-x509)) |
| Certificate Request: PKCS#10 | ❌ | 0/1 |  | The server: [K9](#k9-objects-it-does-not-register) Objects it does not register |
| Private Key: PKCS#12 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| ML-KEM Private Key: Seed Private Key | N/A | – |  |  |
| ML-KEM Private Key: PKCS#8 | N/A | – |  |  |
| ML-KEM Public Key: X.509 | N/A | – |  |  |
| ML-DSA Private Key: Seed Private Key | N/A | – |  |  |
| ML-DSA Private Key: PKCS#8 | N/A | – |  |  |
| ML-DSA Public Key: X.509 | N/A | – |  |  |
| Key Compression Type: EC Public Key Type Uncompressed | ❌ | 0/1 |  | Refused by the server ([checks](#check-7-key-compression-type-ec-public-key-type-uncompressed)) |
| Key Compression Type: EC Public Key Type X9.62 Compressed Prime | ❌ | 0/1 |  | Refused by the server ([checks](#check-7-key-compression-type-ec-public-key-type-x962-compressed-prime)) |

## 8. Algorithms: symmetric key generation (Create)

| Key | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| AES-128 | ✅ | 1/1 |  |  |
| AES-192 | ✅ | 1/1 |  |  |
| AES-256 | ✅ | 1/1 |  |  |
| AES-512 (for XTS) | ✅ | 1/1 |  |  |
| ChaCha20-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-chacha20-256)) |
| ChaCha20-Poly1305-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-chacha20-poly1305-256)) |
| HMAC-SHA1 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-hmac-sha1)) |
| HMAC-SHA224 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-hmac-sha224)) |
| HMAC-SHA256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-hmac-sha256)) |
| HMAC-SHA384 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-hmac-sha384)) |
| HMAC-SHA512 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-hmac-sha512)) |
| HMAC-SHA3-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-hmac-sha3-256)) |
| HMAC-SHA3-512 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-hmac-sha3-512)) |
| 3DES-168 | ❌ | 0/1 |  | Neither: [K23](#k23-the-length-of-a-3des-key) The length of a 3DES key |
| Camellia-256 | ✅ | 1/1 |  |  |
| ARIA-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-aria-256)) |
| SM4-128 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-sm4-128)) |
| Twofish-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-twofish-256)) |
| Secret Data (Create) | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-secret-data-create)) |

## 9. Algorithms: key pairs (Create Key Pair)

| Key pair | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| RSA-1024 | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| RSA-2048 | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| RSA-3072 | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| RSA-4096 | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| EC P-192 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| EC P-224 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| EC P-256 | ❌ | 0/4 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| EC P-384 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| EC P-521 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| EC secp256k1 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| EC brainpoolP256r1 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| X25519 | ❌ | 0/2 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| X448 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| Ed25519 | ❌ | 0/2 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| Ed448 | ❌ | 0/1 |  | Refused by the server ([checks](#check-9-ed448)) |
| DSA-2048 | ❌ | 0/1 |  | Refused by the server ([checks](#check-9-dsa-2048)) |
| DH-2048 | ❌ | 0/1 |  | Refused by the server ([checks](#check-9-dh-2048)) |
| ML-KEM-512 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| ML-KEM-768 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| ML-KEM-1024 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| ML-DSA-44 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| ML-DSA-65 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| ML-DSA-87 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| SLH-DSA-SHA2-128s | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |

## 10. Algorithms and modes: Encrypt and Decrypt

| Algorithm | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| AES-GCM | ✅ | 4/4 |  |  |
| AES-CBC (PKCS#5 padding) | ⚠️ | 2/3 |  | Refused by the server ([checks](#check-10-aes-cbc-pkcs5-padding)) |
| AES-CBC (no padding) | ❌ | 0/1 |  | Refused by the server ([checks](#check-10-aes-cbc-no-padding)) |
| AES-ECB | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-10-aes-ecb)) |
| AES-CTR | ✅ | 1/1 |  |  |
| AES-CFB | ✅ | 1/1 |  |  |
| AES-OFB | ✅ | 1/1 |  |  |
| AES-CCM | ❌ | 0/1 |  | Refused by the server ([checks](#check-10-aes-ccm)) |
| AES-XTS | ❌ | 0/2 |  | Refused by the server ([checks](#check-10-aes-xts)) |
| AES Key Wrap (RFC 3394) as a mode of Encrypt | ❌ | 0/1 |  | Refused by the server ([checks](#check-10-aes-key-wrap-rfc-3394-as-a-mode-of-encrypt)) |
| AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt | ❌ | 0/1 |  | Refused by the server ([checks](#check-10-aes-key-wrap-with-padding-rfc-5649-as-a-mode-of-encrypt)) |
| ChaCha20-Poly1305 | ❌ | 0/2 |  | Refused by the server ([checks](#check-10-chacha20-poly1305)) |
| ChaCha20 | ❌ | 0/2 |  | Refused by the server ([checks](#check-10-chacha20)) |
| 3DES-CBC | ❌ | 0/1 |  | Neither: [K23](#k23-the-length-of-a-3des-key) The length of a 3DES key |
| RSA-OAEP | ❌ | 0/5 |  | The server: [K4](#k4-cryptographic-parameters-of-kmip-14-and-later) Cryptographic Parameters of KMIP 1.4 and later |
| RSA PKCS#1 v1.5 | ❌ | 0/1 |  | Refused by the server ([checks](#check-10-rsa-pkcs1-v15)) |

## 11. Algorithms: Sign and Signature Verify

| Algorithm | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| RSASSA-PSS, SHA-256 | ❌ | 0/3 |  | The server: [K4](#k4-cryptographic-parameters-of-kmip-14-and-later) Cryptographic Parameters of KMIP 1.4 and later |
| RSASSA-PSS, SHA-384 | ❌ | 0/1 |  | The server: [K4](#k4-cryptographic-parameters-of-kmip-14-and-later) Cryptographic Parameters of KMIP 1.4 and later |
| RSASSA-PSS, SHA-512 | ❌ | 0/1 |  | The server: [K4](#k4-cryptographic-parameters-of-kmip-14-and-later) Cryptographic Parameters of KMIP 1.4 and later |
| RSA PKCS#1 v1.5, SHA-1 | ✅ | 1/1 |  |  |
| RSA PKCS#1 v1.5, SHA-256 | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-11-rsa-pkcs1-v15-sha-256)) |
| RSA PKCS#1 v1.5, SHA-384 | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-11-rsa-pkcs1-v15-sha-384)) |
| RSA PKCS#1 v1.5, SHA-512 | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-11-rsa-pkcs1-v15-sha-512)) |
| ECDSA P-256, SHA-256 | ❌ | 0/3 |  | Refused by the server ([checks](#check-11-ecdsa-p-256-sha-256)) |
| ECDSA P-384, SHA-384 | ❌ | 0/2 |  | Refused by the server ([checks](#check-11-ecdsa-p-384-sha-384)) |
| ECDSA P-521, SHA-512 | ❌ | 0/2 |  | Refused by the server ([checks](#check-11-ecdsa-p-521-sha-512)) |
| ECDSA secp256k1, SHA-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-11-ecdsa-secp256k1-sha-256)) |
| Ed25519 | ❌ | 0/1 |  | Refused by the server ([checks](#check-11-ed25519)) |
| Ed448 | ❌ | 0/1 |  | Refused by the server ([checks](#check-11-ed448)) |
| Digested Data (RSASSA-PSS, SHA-256) | ❌ | 0/1 |  | The server: [K10](#k10-data-in-parts-and-digested-data) Data in parts, and Digested Data |
| Digested Data (RSA PKCS#1 v1.5, SHA-256) | ❌ | 0/1 |  | The server: [K10](#k10-data-in-parts-and-digested-data) Data in parts, and Digested Data |
| Digested Data (ECDSA P-256, SHA-256) | ❌ | 0/1 |  | The server: [K10](#k10-data-in-parts-and-digested-data) Data in parts, and Digested Data |
| ML-DSA-65 | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| SLH-DSA-SHA2-128s | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |

## 12. Algorithms: MAC and MAC Verify

| Algorithm | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| HMAC-MD5 | ❌ | 0/3 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| HMAC-SHA1 | ❌ | 0/3 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| HMAC-SHA224 | ❌ | 0/3 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| HMAC-SHA256 | ❌ | 0/3 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| HMAC-SHA384 | ❌ | 0/3 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| HMAC-SHA512 | ❌ | 0/3 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| HMAC-SHA3-224 | ❌ | 0/3 |  | Refused by the server ([checks](#check-12-hmac-sha3-224)) |
| HMAC-SHA3-256 | ❌ | 0/3 |  | Refused by the server ([checks](#check-12-hmac-sha3-256)) |
| HMAC-SHA3-384 | ❌ | 0/3 |  | Refused by the server ([checks](#check-12-hmac-sha3-384)) |
| HMAC-SHA3-512 | ❌ | 0/3 |  | Refused by the server ([checks](#check-12-hmac-sha3-512)) |
| AES-CMAC | ❌ | 0/3 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |

## 13. Algorithms: Hash

| Algorithm | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| MD5 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| SHA-1 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| SHA-224 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| SHA-256 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| SHA-384 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| SHA-512 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| SHA-512/224 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| SHA-512/256 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| SHA3-224 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| SHA3-256 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| SHA3-384 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| SHA3-512 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| RIPEMD-160 | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |

## 14. Algorithms: Derive Key

| Method | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| PBKDF2, SHA-1 | ✅ | 1/1 |  |  |
| PBKDF2, SHA-256 | ✅ | 1/1 |  |  |
| PBKDF2, SHA-512 | ✅ | 1/1 |  |  |
| HKDF, SHA-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-hkdf-sha-256)) |
| HKDF, SHA-512 | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-hkdf-sha-512)) |
| HASH, SHA-256 | ✅ | 1/1 |  |  |
| HMAC, SHA-256 | ❌ | 0/1 |  | The server: [K15](#k15-derive-key-with-hmac-is-hkdf) Derive Key with HMAC is HKDF |
| ENCRYPT | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-encrypt)) |
| NIST 800-108-C | ✅ | 1/1 |  |  |
| NIST 800-108-F | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-nist-800-108-f)) |
| NIST 800-108-DPI | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-nist-800-108-dpi)) |
| Asymmetric Key | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| AWS Signature Version 4 | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-aws-signature-version-4)) |

## 15. Algorithms: key wrapping (Get, Export, Register, Import)

| Scheme | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| AES Key Wrap (RFC 3394) | ❌ | 0/4 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read; The server: [K6](#k6-a-wrapped-key-cannot-be-registered) A wrapped key cannot be registered |
| AES Key Wrap with Padding (RFC 5649) | ❌ | 0/4 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read; The server: [K6](#k6-a-wrapped-key-cannot-be-registered) A wrapped key cannot be registered |
| AES-GCM | ❌ | 0/4 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read; The server: [K6](#k6-a-wrapped-key-cannot-be-registered) A wrapped key cannot be registered |
| RSA-OAEP | ❌ | 0/3 |  | The server: [K4](#k4-cryptographic-parameters-of-kmip-14-and-later) Cryptographic Parameters of KMIP 1.4 and later; The server: [K6](#k6-a-wrapped-key-cannot-be-registered) A wrapped key cannot be registered |
| RSA PKCS#1 v1.5 | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Wrapped for a cloud (RSA-OAEP, then RFC 5649) | ❌ | 0/1 |  | The server: [K4](#k4-cryptographic-parameters-of-kmip-14-and-later) Cryptographic Parameters of KMIP 1.4 and later |
| Encoding Option: TTLV Encoding | ❌ | 0/2 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Wrapping Method: MAC/sign | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |

## 16. Attributes

| Attribute | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Activation Date | ❌ | 0/4 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Alternative Name | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Always Sensitive | ❌ | 0/2 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Application Specific Information | ⚠️ | 1/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Archive Date | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Certificate Attributes | ❌ | 0/3 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Certificate Length | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Certificate Type | ⚠️ | 1/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Certify Counter | N/A | – |  |  |
| Comment | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Compromise Date | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Compromise Occurrence Date | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Contact Information | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Credential Link | N/A | – |  |  |
| Cryptographic Algorithm | ✅ | 1/1 |  |  |
| Cryptographic Domain Parameters | ❌ | 0/1 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| Cryptographic Length | ✅ | 1/1 |  |  |
| Cryptographic Parameters | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Cryptographic Usage Mask | ✅ | 1/1 |  |  |
| Deactivation Date | ❌ | 0/3 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K21](#k21-a-destroyed-object-is-forgotten) A destroyed object is forgotten |
| Deactivation Reason | N/A | – |  |  |
| Decrypt Counter | N/A | – |  |  |
| Description | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Destroy Date | ❌ | 0/1 |  | The server: [K21](#k21-a-destroyed-object-is-forgotten) A destroyed object is forgotten |
| Digest | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Digest: of the Key Material | ❌ | 0/5 |  | The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair; The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Digital Signature Algorithm | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Encrypt Counter | N/A | – |  |  |
| Extractable | ❌ | 0/3 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read; The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Fresh | ❌ | 0/2 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Group Link | N/A | – |  |  |
| Initial Date | ✅ | 1/1 |  |  |
| Key Format Type | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Key Value Location | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Key Value Present | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Last Change Date | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Lease Time | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Link | ❌ | 0/4 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read; The server: [K5](#k5-no-elliptic-curves-in-create-key-pair) No elliptic curves in Create Key Pair |
| Name | ⚠️ | 1/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Never Extractable | ❌ | 0/2 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read; The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| NIST Key Type | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| NIST Security Category | N/A | – |  |  |
| Object Class | N/A | – |  |  |
| Object Group | ⚠️ | 1/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Object Type | ✅ | 1/1 |  |  |
| Opaque Data Type | ❌ | 0/1 |  | The server: [K9](#k9-objects-it-does-not-register) Objects it does not register |
| Original Creation Date | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| PKCS#12 Friendly Name | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Process Start Date | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Protect Stop Date | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Protection Level | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Protection Period | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Protection Storage Mask | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Quantum Safe | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Random Number Generator | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Revocation Reason | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Rotate Automatic | N/A | – |  |  |
| Rotate Date | N/A | – |  |  |
| Rotate Generation | N/A | – |  |  |
| Rotate Interval | N/A | – |  |  |
| Rotate Latest | N/A | – |  |  |
| Rotate Name | N/A | – |  |  |
| Rotate Offset | N/A | – |  |  |
| Sensitive | ⚠️ | 2/4 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K14](#k14-a-sensitive-key-is-given-in-the-clear) A sensitive key is given in the clear |
| Short Unique Identifier | ❌ | 0/2 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Sign Counter | N/A | – |  |  |
| Signature Verify Counter | N/A | – |  |  |
| State | ⚠️ | 1/2 |  | The server: [K21](#k21-a-destroyed-object-is-forgotten) A destroyed object is forgotten |
| Unique Identifier | ✅ | 1/1 |  |  |
| Usage Limits | ❌ | 0/2 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Vendor Attribute | ❌ | 0/3 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| X.509 Certificate Identifier | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| X.509 Certificate Issuer | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| X.509 Certificate Subject | ❌ | 0/2 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read; The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |

## 17. What each KMIP version defines

| Rule | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Query Operations: only operations of the version | ✅ | 1/1 |  |  |
| Query Objects: only object types of the version | ❌ | 0/1 |  | The server: [K17](#k17-query-says-less-than-there-is) Query says less than there is |
| Get Attributes: every attribute as the version defines it | ✅ | 1/1 |  |  |
| Links: Link (2.0, 2.1), an attribute for each type (3.0) | ❌ | 0/1 |  | The server: [K13](#k13-get-attributes-is-not-answered-when-it-has-none-of-them) Get Attributes is not answered when it has none of them |
| Groups: Object Group (2.0, 2.1), Group Link (3.0) | ✅ | 1/1 |  |  |
| Unique Identifier: a Name Reference (3.0) | N/A | – |  |  |

## 18. Changing keys and algorithms: what the server does by itself

| Behaviour | Measured 2.0 | Passed 2.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Re-key: the Name moves to the new key | ❌ | 0/1 |  | Refused by the server ([checks](#check-18-re-key-the-name-moves-to-the-new-key)) |
| Re-key: the old key still decrypts | ❌ | 0/1 |  | Refused by the server ([checks](#check-18-re-key-the-old-key-still-decrypts)) |
| Re-key: a new Cryptographic Length | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Locate by Name and State: the key in use after Re-key | ❌ | 0/1 |  | Refused by the server ([checks](#check-18-locate-by-name-and-state-the-key-in-use-after-re-key)) |
| Locate by Rotate Name and Rotate Latest | N/A | – |  |  |
| Batch: Decrypt with Ephemeral, then Encrypt of its output | ❌ | 0/1 |  | The server: [K12](#k12-the-id-placeholder-in-a-batch) The ID Placeholder in a batch |
| Replacement links written by the client | ❌ | 0/1 |  | The server: [K2](#k2-operations-it-does-not-read) Operations it does not read |
| Rotate Automatic: a short interval rotates the key | N/A | – |  |  |
| Quantum Safe: AES-128 for 13 years is refused (QS-M-2) | ❌ | 0/1 |  | The server: [K3](#k3-attributes-it-does-not-read) Attributes it does not read |
| Opaque Object: Last Change Date follows a change | ❌ | 0/1 |  | The server: [K9](#k9-objects-it-does-not-register) Objects it does not register |
| Protect Stop Date: past it, Encrypt is refused | ❌ | 0/1 |  | Refused by the server ([checks](#check-18-protect-stop-date-past-it-encrypt-is-refused)) |
| Set Constraints: a Create outside them is refused | · | – |  |  |
| Application Specific Information: two instances in one Create | ❌ | 0/1 |  | The server: [K22](#k22-several-values-of-one-attribute-in-a-request) Several values of one attribute in a request |
| Application Specific Information: 1024 characters of Application Data | ✅ | 1/1 |  |  |
| Application Specific Information: in the common attributes of Create Key Pair | ✅ | 1/1 |  |  |
| Application Specific Information: kept by Register | ✅ | 1/1 |  |  |
| Application Specific Information: Re-key gives it to the new key | ❌ | 0/1 |  | Refused by the server ([checks](#check-18-application-specific-information-re-key-gives-it-to-the-new-key)) |

<!-- End of the tables of the report. -->

## The differences

Analysis of the results above, which `kmipkit-verify`
(`verifications/runners/rust`) generates.

- Server: PyKMIP 0.11.0 from PyPI (2026-09-09), as
  [`verifications/servers/pykmip`](../../verifications/servers/pykmip/README.md) starts it, with an
  empty database. The code of `master` on the day of the run (commit `4815637`) is that of 0.11.0, but
  for its version number.
- Client: a build of KMIPKit 1.6.1, before its release, KMIP 2.0, on 2026-12-30.
- Claims: none.
- Standard: the OASIS *KMIP Specification* 2.0, OASIS Standard of 2019-10-31. The numbers of
  sections and tables are of it.

"Refused by the server" in the tables is what the server says that it does not have: algorithms,
formats, derivation and wrapping methods. The differences below have the rest. Each was seen in a
check of the suite, and its cause read in the server's code or in its log.

### K1. A request it cannot read is answered in KMIP 1.0

*Whose:* the server.

When the server cannot read a request, whole or in part, it answers with one batch item without an operation, *Operation Failed*, *Invalid Message*, "Error parsing request message. See server logs for more information.", in a message whose *Protocol Version* is 1.0 (`kmip/services/server/session.py`, `_handle_message_loop`), whatever the version of the request. The version of the request is known by then in most cases. KMIP 2.0 has the version of a message in 9.16, and for these requests the *Result Reasons* *Operation Not Supported*, *Unsupported Attribute* or *Unsupported Protocol Version* (11.45, table 439).

KMIPKit speaks 2.0, 2.1 and 3.0, and from 1.6.1 on it gives this answer as what it is, a refusal of the server, with its reason, its text and its version: `refused (Invalid Message) in KMIP 1.0` ([the kinds of error](../diagnostics.md#error-kinds)). With 1.6.0 it is an answer that is not valid, "KMIP 1.0 is not supported". **With this server, read *Invalid Message* as "the server could not read the request"**: the cause is in the server's log. The same comes back when a client asks for KMIP 2.1 or 3.0, and when the server does not take the client certificate (*Authentication Not Successful*, "Error verifying the client certificate").

Which requests they are, is in K2 to K12.

### K2. Operations it does not read

*Whose:* the server. *Rows:* 1 Add Attribute; 1 Archive; 1 Cancel; 1 Certify; 1 Create Split Key; 1 Delegated Login; 1 Delete Attribute; 1 Export; 1 Hash; 1 Import; 1 Interop; 1 Join Split Key; 1 Log; 1 Login; 1 Logout; 1 MAC Verify; 1 Modify Attribute; 1 Notify; 1 Obtain Lease; 1 PKCS#11; 1 Poll; 1 Put; 1 RNG Retrieve; 1 RNG Seed; 1 Re-certify; 1 Recover; 1 Set Endpoint Role; 1 Validate; 4 Split Key; 5 Credential; 5 Data Length; 7 Symmetric Key: Raw; 7 RSA Private Key: PKCS#8; 7 RSA Public Key: X.509; 7 EC Private Key: PKCS#8; 7 EC Public Key: X.509; 7 Private Key: PKCS#12; 12 HMAC-MD5; 12 HMAC-SHA1; 12 HMAC-SHA224; 12 HMAC-SHA256; 12 HMAC-SHA384; 12 HMAC-SHA512; 12 AES-CMAC; 13 MD5; 13 SHA-1; 13 SHA-224; 13 SHA-256; 13 SHA-384; 13 SHA-512; 13 SHA-512/224; 13 SHA-512/256; 13 SHA3-224; 13 SHA3-256; 13 SHA3-384; 13 SHA3-512; 13 RIPEMD-160; 15 AES Key Wrap (RFC 3394); 15 AES Key Wrap with Padding (RFC 5649); 15 AES-GCM; 16 Activation Date; 16 Alternative Name; 16 Application Specific Information; 16 Archive Date; 16 Certificate Attributes; 16 Certificate Length; 16 Certificate Type; 16 Comment; 16 Contact Information; 16 Cryptographic Parameters; 16 Deactivation Date; 16 Description; 16 Digital Signature Algorithm; 16 Link; 16 Name; 16 Object Group; 16 PKCS#12 Friendly Name; 16 Process Start Date; 16 Protect Stop Date; 16 Protection Level; 16 Protection Period; 16 Quantum Safe; 16 Sensitive; 16 Vendor Attribute; 16 X.509 Certificate Identifier; 16 X.509 Certificate Issuer; 16 X.509 Certificate Subject; 18 Replacement links written by the client.

*Add Attribute*, *Archive*, *Cancel*, *Certify*, *Create Split Key*, *Delegated Login*, *Export*, *Hash*, *Import*, *Interop*, *Join Split Key*, *Log*, *Login*, *MAC Verify*, *Notify*, *Obtain Lease*, *PKCS#11*, *Poll*, *Put*, *Recover*, *RNG Retrieve*, *RNG Seed*, *Set Endpoint Role* and *Validate* are not in the server: it has no reader of their payload (`kmip/core/factories/payloads`), so the answer is that of K1. *Check*, *Re-key* and *Re-key Key Pair*, which it does read, are refused with *Operation Not Supported*, which is what KMIP 2.0 has for it (table 439). No server has to have them all (14.2). *Set Attribute*, *Modify Attribute* and *Delete Attribute* are in the server; their checks begin with an *Add Attribute* or with a *Description* (K3), and do not reach them. By hand, *Set Attribute* works (*Sensitive*), *Modify Attribute* too (*Name*, with the *Current Attribute*), and *Delete Attribute* with the value (*Object Group*). *Delete Attribute* of a *Name* fails, *General Failure*, and with an *Attribute Reference* that is a tag, the second form of table 146, the request is not read (K1).

### K3. Attributes it does not read

*Whose:* the server. *Rows:* 1 Adjust Attribute; 1 Get Usage Allocation; 1 Locate; 1 Register; 1 Set Attribute; 5 Attribute; 16 Alternative Name; 16 Comment; 16 Description; 16 Extractable; 16 Key Value Location; 16 Key Value Present; 16 Link; 16 Never Extractable; 16 NIST Key Type; 16 PKCS#12 Friendly Name; 16 Protection Level; 16 Protection Period; 16 Quantum Safe; 16 Usage Limits; 16 Vendor Attribute; 18 Re-key: a new Cryptographic Length; 18 Quantum Safe: AES-128 for 13 years is refused (QS-M-2); 5 Key Wrapping Data; 5 Key Wrapping Specification; 15 AES Key Wrap (RFC 3394); 15 AES Key Wrap with Padding (RFC 5649); 15 AES-GCM; 15 RSA PKCS#1 v1.5; 15 Encoding Option: TTLV Encoding; 15 Wrapping Method: MAC/sign.

An attribute without a reader makes the whole request unreadable (K1): *Alternative Name*, *Comment*, *Description*, *Extractable*, *Key Value Location*, *Link*, *NIST Key Type*, *Original Creation Date*, *PKCS#12 Friendly Name*, *Protection Level*, *Protection Period*, *Protection Storage Mask*, *Quantum Safe*, *Usage Limits* and *Vendor Attribute* (4.2 to 4.53). For the attributes it reads and does not keep, *Activation Date*, *Contact Information*, *Cryptographic Parameters*, *Deactivation Date*, *Process Start Date* and *Protect Stop Date*, *Create* and *Register* are refused with *Invalid Field*. So the checks of wrapping stop at the *Register* of the wrapping key: KMIP 2.0 wraps only with *Cryptographic Parameters* that the key has as an attribute (7.14), and the checks give it them ([K7](#k7-a-wrapped-key-comes-in-a-structure) says what the server does without them). It keeps *Name*, *Object Group*, *Application Specific Information*, *Cryptographic Usage Mask* and *Sensitive*.

### K4. Cryptographic Parameters of KMIP 1.4 and later

*Whose:* the server. *Rows:* 1 Sign; 1 Signature Verify; 5 Signature Data; 10 RSA-OAEP; 11 RSASSA-PSS, SHA-256; 11 RSASSA-PSS, SHA-384; 11 RSASSA-PSS, SHA-512; 15 RSA-OAEP; 15 Wrapped for a cloud (RSA-OAEP, then RFC 5649).

*Salt Length*, *Mask Generator*, *Mask Generator Hashing Algorithm*, *P Source* and *Trailer Field* are fields of *Cryptographic Parameters* (4.16) that the server does not read: with any of them the request is that of K1. RSASSA-PSS with its salt length and its mask, and RSA-OAEP with its mask, need them. Without them, the server signs with RSASSA-PSS with a salt as long as it can be (`kmip/services/server/crypto/engine.py`); it encrypts with symmetric keys only, and wraps with AES (RFC 3394) only.

### K5. No elliptic curves in Create Key Pair

*Whose:* the server. *Rows:* 6 EC Private Key; 6 EC Public Key; 9 EC P-192; 9 EC P-224; 9 EC P-256; 9 EC P-384; 9 EC P-521; 9 EC secp256k1; 9 EC brainpoolP256r1; 9 X25519; 9 X448; 9 Ed25519; 9 ML-KEM-512; 9 ML-KEM-768; 9 ML-KEM-1024; 9 ML-DSA-44; 9 ML-DSA-65; 9 ML-DSA-87; 9 SLH-DSA-SHA2-128s; 11 ML-DSA-65; 11 SLH-DSA-SHA2-128s; 14 Asymmetric Key; 16 Cryptographic Domain Parameters; 16 Digest: of the Key Material; 16 Link.

*Cryptographic Domain Parameters* (4.14), which name the curve, are not read (K1); with the length alone, *Create Key Pair* refuses EC. It makes RSA pairs only. The algorithms of KMIP 3.0 (ML-KEM, ML-DSA, SLH-DSA), sent by their number, are not read either, and KMIP 2.0 does not have them. EC keys made elsewhere are registered and read, in PKCS#8 and X.509.

### K6. A wrapped key cannot be registered

*Whose:* the server. *Rows:* 15 AES Key Wrap (RFC 3394); 15 AES Key Wrap with Padding (RFC 5649); 15 AES-GCM; 15 RSA-OAEP.

In the *Key Block* of a wrapped key, KMIP 2.0 has the *Key Value* as a Byte String (3.1, table 12). The server reads a structure there, always.

### K7. A wrapped key comes in a structure

*Whose:* the server.

Seen with a wrapping key without *Cryptographic Parameters*, which the checks of 1.6.0 used. *Get* with a *Key Wrapping Specification* of AES Key Wrap (RFC 3394) and *No Encoding* works, and the bytes come as the *Key Material* of a *Key Value* structure. For a wrapped key the *Key Value* is a Byte String (3.1, table 12). The other wrapping methods, and *TTLV Encoding*, which is the default of KMIP (3.3 and 7.14), are refused.

### K8. Transparent key structures are not read

*Whose:* the server. *Rows:* 6 Symmetric Key; 6 DSA Private Key; 6 DSA Public Key; 6 RSA Private Key; 6 RSA Public Key; 6 DH Private Key; 6 DH Public Key; 6 EC Private Key; 6 EC Public Key; 7 Symmetric Key: Transparent Symmetric Key; 7 RSA Private Key: Transparent RSA Private Key; 7 RSA Public Key: Transparent RSA Public Key; 7 EC Private Key: Transparent EC Private Key; 7 EC Public Key: Transparent EC Public Key; 7 DSA Private Key: Transparent DSA Private Key; 7 DSA Public Key: Transparent DSA Public Key.

A key in a transparent structure (3.4 to 3.12) cannot be registered: the server builds the object with an empty *Key Material* and fails (K1). It does not convert to them, nor between other formats: a key comes in the format it was registered in.

### K9. Objects it does not register

*Whose:* the server. *Rows:* 4 Certificate Request; 4 Opaque Object; 4 PGP Key; 7 Certificate Request: PKCS#10; 16 Opaque Data Type; 18 Opaque Object: Last Change Date follows a change.

*PGP Key* and *Certificate Request* (2.4 and 2.2) are not in the server. An *Opaque Object* is, with the *Opaque Data Type* 0x80000000 only: the check sends 0x80000001. In KMIP 2.0 all the values of that enumeration are extensions (11.35), so which one is taken is for each server to say.

### K10. Data in parts, and Digested Data

*Whose:* the server. *Rows:* 5 Correlation Value; 5 Init Indicator; 5 Final Indicator; 11 Digested Data (RSASSA-PSS, SHA-256); 11 Digested Data (RSA PKCS#1 v1.5, SHA-256); 11 Digested Data (ECDSA P-256, SHA-256).

*Init Indicator*, *Final Indicator* and *Correlation Value* (the text before 6.1.1), with which data is given in several requests, are not read (K1), and neither is *Digested Data* in *Sign* (6.1.49). KMIP 2.0 has the operations in parts as optional.

### K11. Fields of the header, and Message Extension

*Whose:* the server. *Rows:* 2 Asynchronous Indicator: Prohibited; 2 Asynchronous Indicator: Optional; 2 Asynchronous Indicator: Mandatory; 2 Client Correlation Value.

The *Asynchronous Indicator* is an enumeration in KMIP 2.0 (9.2): the server reads a Boolean, as in KMIP 1.x, and *Prohibited* is not read either. The *Client Correlation Value* (9.9) is not read. A *Message Extension* (9.13) makes the message unreadable, and it is refused as in K1: KMIP asks for that if the extension is critical, and allows it if it is not.

### K12. The ID Placeholder in a batch

*Whose:* the server. *Rows:* 2 Batch: ID Placeholder; 18 Batch: Decrypt with Ephemeral, then Encrypt of its output.

A request whose *Unique Identifier* is left out takes that of the *ID Placeholder* (6.1.1 for *Activate*), and so does one with the value *ID Placeholder* of the *Unique Identifier Enumeration* (11.56). The server reads neither in *Activate*: it needs the identifier, as text. In a batch, make the object first and use its identifier in the next message.

### K13. Get Attributes is not answered when it has none of them

*Whose:* the server. *Rows:* 1 Create Key Pair; 9 RSA-1024; 9 RSA-2048; 9 RSA-3072; 9 RSA-4096; 16 Activation Date; 16 Always Sensitive; 16 Certificate Attributes; 16 Certificate Length; 16 Compromise Date; 16 Compromise Occurrence Date; 16 Digest; 16 Digest: of the Key Material; 16 Digital Signature Algorithm; 16 Extractable; 16 Fresh; 16 Key Format Type; 16 Last Change Date; 16 Lease Time; 16 Never Extractable; 16 Original Creation Date; 16 Protection Storage Mask; 16 Random Number Generator; 16 Revocation Reason; 16 Short Unique Identifier; 16 X.509 Certificate Identifier; 16 X.509 Certificate Issuer; 16 X.509 Certificate Subject; 17 Links: Link (2.0, 2.1), an attribute for each type (3.0).

*Get Attributes* that names only attributes that the object does not have gets no answer: the server fails while it writes it (`kmip/core/messages/payloads/get_attributes.py`), and waits for the next request. KMIP 2.0: "If none of the requested attributes exist, then the response SHALL consist only of the Unique Identifier" (6.1.20). The client ends with `TIMEOUT` after the time of its connection, 30 seconds by default, twice, since a read is sent again once.

A request that names one the object does have is answered, with that one. So ask also for *State* or *Object Type*, or for all of them. What the server has: *Unique Identifier*, *Name*, *Object Type*, *Cryptographic Algorithm*, *Cryptographic Length*, *Cryptographic Usage Mask*, *Certificate Type*, *State*, *Initial Date*, *Object Group*, *Application Specific Information* and *Sensitive*. It has no date but the initial one, no *Digest*, and no *Link* between the keys of a pair. *Create Key Pair* of RSA works: its checks fail here, when they ask for the *Link* of each key.

### K14. A sensitive key is given in the clear

*Whose:* the server. *Rows:* 1 Locate; 16 Sensitive.

*Sensitive* is kept and read back, and *Get* returns the key all the same. KMIP 2.0: "If True then the server SHALL prevent the object value being retrieved (via the Get operation) unless it is wrapped by another key" (4.48). *Locate* by *Sensitive* finds nothing.

### K15. Derive Key with HMAC is HKDF

*Whose:* the server. *Rows:* 14 HMAC, SHA-256.

With the derivation method *HMAC*, the server derives with HKDF (RFC 5869), and the *Derivation Data* as its *info*. KMIP 2.0: "This method derives a key by computing an HMAC over the derivation data" (11.14, table 407), and HKDF is a method of its own there. The key is another one than that of a server that does as the standard says. PBKDF2, HASH and NIST 800-108-C give the right key.

### K16. The default format of Get

*Whose:* the server. *Rows:* 7 Secret Data: Raw; 7 RSA Private Key: PKCS#1; 7 RSA Public Key: PKCS#1; 7 EC Private Key: Transparent EC Private Key; 7 EC Public Key: Transparent EC Public Key.

*Get* without a *Key Format Type* returns the format of *Register*, or that in which the server made the key: PKCS#8 and X.509 for RSA and EC, *Opaque* for *Secret Data*. The defaults of KMIP 2.0 are others (4.26, table 81): PKCS#1 for RSA, *Raw* for *Secret Data*, the transparent structures for EC.

### K17. Query says less than there is

*Whose:* the server. *Rows:* 1 Query; 5 Server Information; 17 Query Objects: only object types of the version.

*Query Objects* is answered with no object type, and *Query Operations* leaves out *Set Attribute*, *Modify Attribute* and *Delete Attribute*, which are in the server (K2). KMIP 2.0: both lists "SHALL list all" (6.1.37, table 258).

### K18. TLS 1.2 only

*Whose:* the server's design. *Rows:* 3 TLS 1.3; 3 TLS 1.3 with X25519MLKEM768.

The server offers TLS 1.2, with eight suites of CBC and, for a certificate with an elliptic curve key, two of AES-GCM. TLS 1.3 is refused. With the other value of its setting `auth_suite`, `Basic`, it is TLS 1.0, which KMIPKit does not speak.

### K19. Undo is refused

*Whose:* the server. *Rows:* 2 Batch Error Continuation Option: Undo.

*Batch Error Continuation Option* *Undo* (9.6) is refused for the whole message, with *Invalid Message*. The first request of the batch gets that error, and the others are *not performed*.

### K20. Create asks for a Cryptographic Usage Mask

*Whose:* neither.

Without one, *Create* and *Create Key Pair* are refused, *Invalid Field*. KMIP 2.0 says that the attribute always has a value, set by the server or by the client (4.17, table 62), and does not say that a request has to have it.

### K21. A destroyed object is forgotten

*Whose:* the server. *Rows:* 16 Deactivation Date; 16 Destroy Date; 16 State.

After *Destroy* nothing is left of the object: *Get Attributes* says *Item Not Found*. KMIP 2.0: "The meta-data for the key material SHALL be retained by the server" (6.1.15).

### K22. Several values of one attribute in a request

*Whose:* the server. *Rows:* 18 Application Specific Information: two instances in one Create.

Two *Application Specific Information* in one *Create* are refused: "Attribute index missing from multivalued attribute". KMIP 2.0 has no attribute index: the values of an attribute are written one after another (4, 5.1).

### K23. The length of a 3DES key

*Whose:* neither. *Rows:* 8 3DES-168; 10 3DES-CBC.

The checks say 168 bits, those of the key without parity, and the server takes 192. KMIP 2.0: "Typically from 112 to 192 bits (depending upon key length and the presence of parity bits)" (3.1, table 11).

### K24. A Result Reason of KMIP 1.x

*Whose:* the server.

Seen like K7. *Get* wrapped with a key that is not symmetric is refused with the *Result Reason* 0x0000000B, *Illegal Operation* in KMIP 1.x and reserved in 2.0 (table 440). KMIPKit gives the number.

### K25. Locate passes over an attribute that the object does not have

*Whose:* the server.

An object without the attribute that *Locate* asks for is taken as one that has it (`kmip/services/server/engine.py`, `_process_locate`): by *Digest* or by *Activation Date*, which the server does not keep, it returns every object. KMIP 2.0: "Returned objects SHALL match all of the attributes in the request" (6.1.27). Seen by hand; no check of the suite shows it. Use *Locate* only by the attributes that the server keeps (K13).

<!-- The list below is copied from the report by `cargo xtask server-pages`. -->

## Every check

One line per check: what was sent and, when the check noted something, what the server answered. "pass" without more means every configuration passed the standard way.

### Operations by KMIP version

- <a id="check-1-activate"></a>**Activate**
    - *a Pre-Active key*: pass. Sent: Create; Activate; Get Attributes (State).
- <a id="check-1-add-attribute"></a>**Add Attribute**
    - *a single-valued attribute not yet set*. Sent: Create; Add Attribute (Comment); Get Attributes (Comment).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
    - *another instance of a multi-valued attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes (Name).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-adjust-attribute"></a>**Adjust Attribute**
    - *increment an Interval*. Sent: Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes.
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-archive"></a>**Archive**
    - *a key*. Sent: Create; Archive.
        - every configuration: server refuses Archive: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-cancel"></a>**Cancel**
    - *an unknown Asynchronous Correlation Value*. Sent: Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - every configuration: server refuses Cancel: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-certify"></a>**Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get of the certificate and of the public key; compare the subject and the key.
        - every configuration: server refuses Certify: Invalid Message: Error parsing request message. See server logs for more information.
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; the subject and the public key are those of the request; verify the signature with the issuer's certificate.
        - every configuration: server refuses Certify: Invalid Message: Error parsing request message. See server logs for more information.
    - *a PKCS#10 certificate request, signed by an authority of the server*. Sent: Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject and the public key are those of the request.
        - every configuration: server refuses Certify a certificate request: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-check"></a>**Check**
    - *Cryptographic Usage Mask*. Sent: Create (Encrypt\|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, or return a mask and no Unique Identifier).
        - every configuration: server refuses Check: Operation Not Supported: Check operation is not supported by the server.
- <a id="check-1-create"></a>**Create**
    - *AES-256 symmetric key*: pass. Sent: Create (Symmetric Key, AES, 256, Encrypt\|Decrypt, Name); Get; Get Attributes (State).
- <a id="check-1-create-credential"></a>**Create Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - every configuration: not in this version: Create Credential does not exist in KMIP 2.0
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - every configuration: not in this version: Create Credential does not exist in KMIP 2.0
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - every configuration: not in this version: Create Credential does not exist in KMIP 2.0
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - every configuration: not in this version: Create Credential does not exist in KMIP 2.0
    - *a certificate*. Sent: Create Credential (Certificate: X.509); Get Attributes (Object Type).
        - every configuration: not in this version: Create Credential does not exist in KMIP 2.0
- <a id="check-1-create-group"></a>**Create Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - every configuration: not in this version: Create Group does not exist in KMIP 2.0
- <a id="check-1-create-key-pair"></a>**Create Key Pair**
    - *RSA-2048*. Sent: Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-1-create-split-key"></a>**Create Split Key**
    - *a new key, XOR*. Sent: Create Split Key (3 parts, threshold 3, XOR, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Invalid Message: Error parsing request message. See server logs for more information.
    - *an existing key, XOR*. Sent: Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); Get Attributes of each part (Object Type).
        - every configuration: server refuses Create Split Key: Invalid Message: Error parsing request message. See server logs for more information.
    - *a new key, Polynomial Sharing GF(2^8)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^8), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Invalid Message: Error parsing request message. See server logs for more information.
    - *a new key, Polynomial Sharing GF(2^16)*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^16), AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Invalid Message: Error parsing request message. See server logs for more information.
    - *a new key, Polynomial Sharing Prime Field*. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing Prime Field, AES-256); Get Attributes (Object Type) of each part.
        - every configuration: server refuses Create Split Key: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-create-user"></a>**Create User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - every configuration: not in this version: Create User does not exist in KMIP 2.0
- <a id="check-1-deactivate"></a>**Deactivate**
    - *an Active key*. Sent: Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State).
        - every configuration: not in this version: Deactivate does not exist in KMIP 2.0
- <a id="check-1-decapsulate"></a>**Decapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate; Decapsulate with the private key; Get both Secret Data, which must be two objects with the same secret.
        - every configuration: not in this version: Decapsulate does not exist in KMIP 2.0
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate; Decapsulate with the private key; Get both Secret Data, which must be two objects with the same secret.
        - every configuration: not in this version: Decapsulate does not exist in KMIP 2.0
- <a id="check-1-decrypt"></a>**Decrypt**
    - *AES-256-GCM, encrypted here*: pass. Sent: Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag).
- <a id="check-1-delegated-login"></a>**Delegated Login**
    - *rights over one operation*. Sent: Delegated Login (Rights: Operations [Get]).
        - every configuration: server refuses Delegated Login: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-delete-attribute"></a>**Delete Attribute**
    - *by Attribute Reference*. Sent: Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute Reference: Comment); Get Attributes.
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
    - *by Current Attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute (Current Attribute: the second Name); Get Attributes.
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-derive-key"></a>**Derive Key**
    - *PBKDF2 with HMAC-SHA256*: pass. Sent: Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL.
- <a id="check-1-destroy"></a>**Destroy**
    - *a Pre-Active key*: pass. Sent: Create; Get; Destroy; Get (must fail); Get Attributes (State).
        - noted: Get after Destroy: Item Not Found
        - noted: Get Attributes after Destroy: Item Not Found
    - *an Active key is refused*: pass. Sent: Create; Activate; Destroy (must fail).
        - noted: refused with Permission Denied
- <a id="check-1-discover-versions"></a>**Discover Versions**
    - *without a list*: pass. Sent: Discover Versions with no Protocol Version.
        - noted: versions: 2.0, 1.4, 1.3, 1.2, 1.1, 1.0
    - *with the client's list*: pass. Sent: Discover Versions with Protocol Version 3.0, 2.1, 2.0.
- <a id="check-1-encapsulate"></a>**Encapsulate**
    - *ML-KEM-768*. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate with the public key (1088 bytes of Data); Get the new Secret Data.
        - every configuration: not in this version: Encapsulate does not exist in KMIP 2.0
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate with the public key (256 bytes of Data); Get the new Secret Data.
        - every configuration: not in this version: Encapsulate does not exist in KMIP 2.0
- <a id="check-1-encrypt"></a>**Encrypt**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
- <a id="check-1-export"></a>**Export**
    - *a symmetric key with its attributes, as the library reads it*. Sent: Register (AES-256); Activate; Export.
        - every configuration: server refuses Export: Invalid Message: Error parsing request message. See server logs for more information.
    - *a symmetric key with its attributes, accepting a Text String as Short Unique Identifier*. Sent: Register (AES-256); Activate; Export.
        - every configuration: server refuses Export: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-get"></a>**Get**
    - *a Deactivated key*: pass. Sent: Create; Activate; Revoke (Cessation of Operation), or Deactivate in KMIP 3.0; Get.
    - *a Compromised key*: pass. Sent: Create; Activate; Revoke (Key Compromise); Get.
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- <a id="check-1-get-attribute-list"></a>**Get Attribute List**
    - *a symmetric key*: pass. Sent: Create; Get Attribute List.
        - noted: attributes: Unique Identifier, Name, Object Type, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, State, Initial Date, Sensitive
- <a id="check-1-get-attributes"></a>**Get Attributes**
    - *named attributes*: pass. Sent: Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Name, Object Type).
    - *all attributes, as the library reads them*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Unique Identifier, Name, Object Type, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, State, Initial Date, Sensitive
    - *all attributes, accepting a Text String as Short Unique Identifier*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Unique Identifier, Name, Object Type, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, State, Initial Date, Sensitive
- <a id="check-1-get-constraints"></a>**Get Constraints**
    - *with no constraints set by the client*. Sent: Get Constraints.
        - every configuration: not in this version: Operation Get Constraints does not exist in KMIP 2.0
- <a id="check-1-get-usage-allocation"></a>**Get Usage Allocation**
    - *a key with Usage Limits*. Sent: Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-hash"></a>**Hash**
    - *SHA-256*. Sent: Hash (SHA-256); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-import"></a>**Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - every configuration: server refuses Export: Invalid Message: Error parsing request message. See server logs for more information.
    - *Replace Existing*. Sent: Import (new identifier); Import again with Replace Existing and other material; Get.
        - every configuration: server refuses Import: Invalid Message: Error parsing request message. See server logs for more information.
    - *a Deactivated key of another server, with its dates*. Sent: Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation Date; Alternative Name); Get Attributes.
        - every configuration: server refuses Import: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-interop"></a>**Interop**
    - *Begin*. Sent: Interop (Begin, an identifier).
        - every configuration: server refuses Interop: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-join-split-key"></a>**Join Split Key**
    - *the threshold of the parts of an existing key, XOR*. Sent: Register (AES-256); Create Split Key (of that key, 3 parts, threshold 3, XOR); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Invalid Message: Error parsing request message. See server logs for more information.
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^8)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^8)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Invalid Message: Error parsing request message. See server logs for more information.
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Invalid Message: Error parsing request message. See server logs for more information.
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-locate"></a>**Locate**
    - *by Name*: pass. Sent: Create with a Name; Locate (Name).
    - *by several attributes*: pass. Sent: Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); Locate (Name and another value of each of the other three in turn, which must find nothing).
    - *Maximum Items and Offset Items*: pass. Sent: Create three keys with one Application Specific Information; Locate (the attribute) with Maximum Items 2, then Offset Items 2.
        - noted: Located Items: None
    - *without Maximum Items: the server's own limit, and Offset Items past it*: pass. Sent: Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate again with Offset Items.
        - noted: 0 identifiers, without Located Items: a limit of the server cannot be seen
    - *by State*: pass. Sent: Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active).
    - *by Activation Date*. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Field: The Activation Date attribute is unsupported.
    - *by Alternative Name*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *by Application Specific Information*: pass. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Create another without it; Locate (the attribute).
    - *by Comment*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *by Contact Information*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Field: The Contact Information attribute is unsupported.
    - *by Cryptographic Parameters*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Field: The Cryptographic Parameters attribute is unsupported.
    - *by Cryptographic Usage Mask*: pass. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Create another without it; Locate (the attribute).
    - *by Deactivation Date*. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Field: The Deactivation Date attribute is unsupported.
    - *by Description*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *by Extractable*. Sent: Create (AES-256, the attribute Extractable(false)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *by Link*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *by Name, beside a key without it*: pass. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
    - *by NIST Key Type*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *by Object Group*: pass. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Create another without it; Locate (the attribute).
    - *by PKCS#12 Friendly Name*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *by Process Start Date*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Field: The Process Start Date attribute is unsupported.
    - *by Protect Stop Date*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Field: The Protect Stop Date attribute is unsupported.
    - *by Protection Level*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *by Protection Period*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *by Protection Storage Mask*. Sent: Create (AES-256, Protection Storage Masks: Software, Hardware); Get Attributes (the attribute); Locate (the attribute); Locate (the other mask, which must not find it).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *by Quantum Safe*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *by Rotate Automatic*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Create another without it; Locate (the attribute).
        - every configuration: not in this version: Rotate Automatic does not exist in KMIP 2.0
    - *by Rotate Interval*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Create another without it; Locate (the attribute).
        - every configuration: not in this version: Rotate Interval does not exist in KMIP 2.0
    - *by Rotate Name*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - every configuration: not in this version: Rotate Name does not exist in KMIP 2.0
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - every configuration: not in this version: Rotate Offset does not exist in KMIP 2.0
    - *by Sensitive*. Sent: Create (AES-256, the attribute Sensitive(true)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate does not find the object (0 others found)
    - *by Usage Limits*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *by Vendor Attribute*. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: [AttributeValue: (hidden)] })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-log"></a>**Log**
    - *a message*. Sent: Log with a Log Message.
        - every configuration: server refuses Log: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-login"></a>**Login**
    - *a ticket that authenticates later requests*. Sent: Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); Create with the Ticket as the only Credential.
        - every configuration: server refuses Login: Invalid Message: Error parsing request message. See server logs for more information.
        - noted: the server also does it without a Credential (it knows the client by its TLS certificate, or asks for none): that it reads the ticket is not proved
- <a id="check-1-logout"></a>**Logout**
    - *the ticket stops working*. Sent: Login; Create with the Ticket as the only Credential; Logout (Ticket); the same Create (must fail).
        - every configuration: server refuses Login: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-mac"></a>**MAC**
    - *HMAC-SHA256*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
- <a id="check-1-mac-verify"></a>**MAC Verify**
    - *HMAC-SHA256, computed here*. Sent: Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-modify-attribute"></a>**Modify Attribute**
    - *a single-valued attribute*. Sent: Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes.
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
    - *one instance of a multi-valued attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute (Current Attribute: the first Name, New Attribute: a third Name); Get Attributes.
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-notify"></a>**Notify**
    - *sent by the client*. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
        - every configuration: server refuses Notify: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-obliterate"></a>**Obliterate**
    - *a Pre-Active key*. Sent: Create; Obliterate; Get Attributes (State), which must not find the object.
        - every configuration: not in this version: Obliterate does not exist in KMIP 2.0
- <a id="check-1-obtain-lease"></a>**Obtain Lease**
    - *a key*. Sent: Create; Obtain Lease.
        - every configuration: server refuses Obtain Lease: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-pkcs11"></a>**PKCS#11**
    - *C_Initialize*. Sent: PKCS#11 (Function 1, C_Initialize).
        - every configuration: server refuses PKCS#11: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-ping"></a>**Ping**
    - *plain*. Sent: Ping.
        - every configuration: not in this version: Operation Ping does not exist in KMIP 2.0
- <a id="check-1-poll"></a>**Poll**
    - *an unknown Asynchronous Correlation Value*. Sent: Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - every configuration: server refuses Poll: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-process"></a>**Process**
    - *an unknown Asynchronous Correlation Value*. Sent: Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - every configuration: not in this version: Operation Process does not exist in KMIP 2.0
    - *a pending Create*. Sent: Create (Asynchronous Indicator Mandatory); Process; Poll, whose answer must be that of the Create, and not Operation Pending.
        - every configuration: not in this version: Process does not exist in KMIP 2.0
- <a id="check-1-put"></a>**Put**
    - *sent by the client*. Sent: Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request.
        - every configuration: server refuses Put: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-query"></a>**Query**
    - *operations, objects, server information*. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - every configuration: wrong result: no object types
        - noted: operations: Create, Create Key Pair, Register, Derive Key, Locate, Get, Get Attributes, Get Attribute List, Activate, Revoke, Destroy, Query, Discover Versions, Encrypt, Decrypt, Sign, Signature Verify, MAC
        - noted: object types: 
        - noted: vendor: Some("PyKMIP 0.11.0 Software Server")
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
        - every configuration: not in this version: Query Credential Information does not exist in KMIP 2.0
- <a id="check-1-query-asynchronous-requests"></a>**Query Asynchronous Requests**
    - *all requests*. Sent: Query Asynchronous Requests with no filter.
        - every configuration: not in this version: Operation Query Asynchronous Requests does not exist in KMIP 2.0
    - *a pending Create is listed*. Sent: Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation Value); Poll, whose answer must be that of the Create.
        - every configuration: not in this version: Query Asynchronous Requests does not exist in KMIP 2.0
- <a id="check-1-rng-retrieve"></a>**RNG Retrieve**
    - *32 bytes*. Sent: RNG Retrieve (Data Length 32), twice.
        - every configuration: server refuses RNG Retrieve: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-rng-seed"></a>**RNG Seed**
    - *32 bytes*. Sent: RNG Seed (Data: 32 bytes).
        - every configuration: server refuses RNG Seed: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-re-provision"></a>**Re-Provision**
    - *never sent*. Sent: nothing.
        - every configuration: not run: it would make the credential of this run invalid
- <a id="check-1-re-certify"></a>**Re-certify**
    - *a certificate the server issued*. Sent: Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get (another certificate with the same subject and public key, or the request's); Get Attributes (Link).
        - every configuration: server refuses Certify a certificate request: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-re-key"></a>**Re-key**
    - *an Active AES key*. Sent: Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both.
        - every configuration: server refuses Re-key: Operation Not Supported: Rekey operation is not supported by the server.
    - *with an Offset*. Sent: Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, Activation Date).
        - every configuration: server refuses Re-key: Operation Not Supported: Rekey operation is not supported by the server.
- <a id="check-1-re-key-key-pair"></a>**Re-key Key Pair**
    - *an Active RSA-2048 pair*. Sent: Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old private keys.
        - every configuration: server refuses Re-key Key Pair: Operation Not Supported: Rekey_Key_Pair operation is not supported by the server.
- <a id="check-1-recover"></a>**Recover**
    - *a key*. Sent: Create; Archive; Recover; Get.
        - every configuration: server refuses Archive: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-register"></a>**Register**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
    - *a key of another server, with its dates and an Alternative Name*. Sent: Register (AES-256; Activation Date in the past, Original Creation Date, Alternative Name); Get Attributes; Locate (Alternative Name).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-revoke"></a>**Revoke**
    - *Cessation of Operation*: pass. Sent: Create; Activate; Revoke (Cessation of Operation); Get Attributes (State).
    - *Key Compromise with a Compromise Occurrence Date*: pass. Sent: Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (State).
- <a id="check-1-set-attribute"></a>**Set Attribute**
    - *replace the value of an attribute*. Sent: Create; Set Attribute (Description) twice; Get Attributes (Description).
        - every configuration: server refuses Set Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-set-constraints"></a>**Set Constraints**
    - *a constraint every object of this suite satisfies, then those of before*. Sent: Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; Set Constraints (those of before, none or else empty); Get Constraints.
        - every configuration: not run: needs --server-settings
- <a id="check-1-set-defaults"></a>**Set Defaults**
    - *a default Cryptographic Length for symmetric keys*. Sent: Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (those of before, or none); Query (Query Defaults Information).
        - every configuration: not run: needs --server-settings
    - *Query Defaults Information returns them*. Sent: Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (those of before, or none); Query (Query Defaults Information).
        - every configuration: not run: needs --server-settings
- <a id="check-1-set-endpoint-role"></a>**Set Endpoint Role**
    - *the client asks to be the server*. Sent: Set Endpoint Role (Server).
        - every configuration: server refuses Set Endpoint Role: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-sign"></a>**Sign**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - every configuration: server refuses Sign: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-signature-verify"></a>**Signature Verify**
    - *RSA-2048, RSASSA-PSS with SHA-256, signed here*. Sent: Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then altered data).
        - every configuration: server refuses Signature Verify: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-1-validate"></a>**Validate**
    - *a certificate in the request*. Sent: Validate (Certificate: self-signed, made here, or else one the server issued); Validate of the same with its signature altered (must not be Valid).
        - every configuration: server refuses Validate: Invalid Message: Error parsing request message. See server logs for more information.
    - *a certificate on the server*. Sent: Certify; Validate (Unique Identifier); Get; Register the certificate with its signature altered; Validate (its Unique Identifier; must not be Valid).
        - every configuration: server refuses Certify a certificate request: Invalid Message: Error parsing request message. See server logs for more information.
### Messages: batches and the Asynchronous Indicator

- <a id="check-2-batch-several-operations-in-one-message"></a>**Batch: several operations in one message**
    - *Create, Create and Query*: pass. Sent: One message with Create (AES-256), Create (AES-128) and Query (Query Operations); then Get of each key.
- <a id="check-2-batch-id-placeholder"></a>**Batch: ID Placeholder**
    - *written as the Unique Identifier Enumeration value ID Placeholder*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes (State).
        - every configuration: server refuses Batch: Invalid Message: Error parsing request message. See server logs for more information.
    - *by leaving the Unique Identifier out*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes (State).
        - every configuration: server refuses Batch: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-2-batch-error-continuation-option-stop-and-the-default"></a>**Batch Error Continuation Option: Stop (and the default)**
    - *no Batch Error Continuation Option*: pass. Sent: One message with Create, Get of an object that does not exist, and Create; then Get Attributes of the first key and Locate (the Name of the second, which must find nothing).
        - noted: the request after the failure: no answer (not performed)
    - *Stop*: pass. Sent: One message with Create, Get of an object that does not exist, and Create; then Get Attributes of the first key and Locate (the Name of the second, which must find nothing).
        - noted: the request after the failure: no answer (not performed)
- <a id="check-2-batch-error-continuation-option-continue"></a>**Batch Error Continuation Option: Continue**
    - *a failure in the middle*: pass. Sent: One message (Continue) with Create, Get of an object that does not exist, and Create; then Get Attributes of both keys.
- <a id="check-2-batch-error-continuation-option-undo"></a>**Batch Error Continuation Option: Undo**
    - *a failure after a Create*. Sent: One message (Undo) with Create and Get of an object that does not exist; then Locate (the Name of the key).
        - every configuration: wrong result: Get of an object that does not exist: Err(NotPerformed)
        - noted: the Create that was undone: Operation Failed, Invalid Message: Undo option for batch handling is not supported.
- <a id="check-2-asynchronous-indicator-prohibited"></a>**Asynchronous Indicator: Prohibited**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, Poll, whose answer must be that of the Create, and Locate (the Name).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
        - noted: the server's answer: Operation Failed, Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-2-asynchronous-indicator-optional"></a>**Asynchronous Indicator: Optional**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, Poll, whose answer must be that of the Create, and Locate (the Name).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
        - noted: the server's answer: Operation Failed, Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-2-asynchronous-indicator-mandatory"></a>**Asynchronous Indicator: Mandatory**
    - *on a Create*. Sent: Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, Poll, whose answer must be that of the Create, and Locate (the Name).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
        - noted: the server's answer: Operation Failed, Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-2-maximum-response-size"></a>**Maximum Response Size**
    - *on a Query*: pass. Sent: Query (Query Operations) with a Maximum Response Size of 64 bytes, which no answer fits: it must be refused with Response Too Large.
- <a id="check-2-client-correlation-value"></a>**Client Correlation Value**
    - *on a Query*. Sent: Query (Query Operations) with a Client Correlation Value.
        - every configuration: server refuses Query: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-2-message-extension"></a>**Message Extension**
    - *not critical*: pass. Sent: Query (Query Operations) with a Message Extension of an unknown vendor, which is not critical: the server may pass over it.
        - noted: the server refused the message: Invalid Message
    - *critical*: pass. Sent: Query (Query Operations) with a Message Extension of an unknown vendor, which is critical: the server must refuse the message.
        - noted: the server refused the message: Invalid Message
### Connection: TLS and the network

- <a id="check-3-tls-12"></a>**TLS 1.2**
    - *nothing newer offered*: pass. Sent: Query (Server Information), offering TLS 1.2 at most.
- <a id="check-3-tls-13"></a>**TLS 1.3**
    - *nothing older accepted*. Sent: Query (Server Information), accepting TLS 1.3 only.
        - every configuration: transport error at connect as the check asks: KMIPKit: the TLS handshake failed: the other end refused it (ssl/tls alert handshake failure)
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
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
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
    - *Get a part that Create Split Key made*. Sent: Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part.
        - every configuration: server refuses Create Split Key: Invalid Message: Error parsing request message. See server logs for more information.
    - *Register and Get*: pass. Sent: Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get.
- <a id="check-4-secret-data"></a>**Secret Data**
    - *Register and Get*: pass. Sent: Register (Secret Data, Password, Raw); Get.
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - every configuration: server refuses Create: Invalid Field: Cannot create a SecretData object with the Create operation.
- <a id="check-4-opaque-object"></a>**Opaque Object**
    - *Register and Get*. Sent: Register (Opaque Object, a vendor Opaque Data Type); Get.
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-4-pgp-key"></a>**PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - every configuration: server refuses Create: Invalid Field: Cannot create a PgpKey object with the Create operation.
    - *Register a key block made here*. Sent: Register (PGP Key, version 4, an ASCII-armored public key of RFC 4880); Get, which gives the same key.
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-4-user"></a>**User**
    - *with a password*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
        - every configuration: not in this version: Create User does not exist in KMIP 2.0
- <a id="check-4-group"></a>**Group**
    - *with a Name*. Sent: Create Group (Name); Get Attributes (Object Type).
        - every configuration: not in this version: Create Group does not exist in KMIP 2.0
- <a id="check-4-password-credential"></a>**Password Credential**
    - *a password*. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
        - every configuration: not in this version: Create Credential does not exist in KMIP 2.0
- <a id="check-4-device-credential"></a>**Device Credential**
    - *a device*. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
        - every configuration: not in this version: Create Credential does not exist in KMIP 2.0
- <a id="check-4-one-time-password-credential"></a>**One Time Password Credential**
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - every configuration: not in this version: Create Credential does not exist in KMIP 2.0
- <a id="check-4-hashed-password-credential"></a>**Hashed Password Credential**
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - every configuration: not in this version: Create Credential does not exist in KMIP 2.0
### Base objects

- <a id="check-5-attribute"></a>**Attribute**
    - *a vendor attribute, set with Create and read back*. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-5-credential"></a>**Credential**
    - *a ticket that authenticates later requests*. Sent: Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); Create with the Ticket as the only Credential.
        - every configuration: server refuses Login: Invalid Message: Error parsing request message. See server logs for more information.
        - noted: the server also does it without a Credential (it knows the client by its TLS certificate, or asks for none): that it reads the ticket is not proved
    - *Username and Password in the request header*: pass. Sent: Query with a Credential (Username and Password).
    - *Device in the request header*: pass. Sent: Query with a Credential (Device: serial number, password, device, network, machine and media identifiers).
    - *none in the request header*: pass. Sent: Query (Server Information) without a Credential, even if --username gives one.
        - noted: no request of this run has a Credential (no --username)
- <a id="check-5-key-block"></a>**Key Block**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- <a id="check-5-key-value"></a>**Key Value**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- <a id="check-5-key-wrapping-data"></a>**Key Wrapping Data**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Register: Invalid Field: The Cryptographic Parameters attribute is unsupported.
- <a id="check-5-key-wrapping-specification"></a>**Key Wrapping Specification**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Register: Invalid Field: The Cryptographic Parameters attribute is unsupported.
- <a id="check-5-server-information"></a>**Server Information**
    - *operations, objects, server information*. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - every configuration: wrong result: no object types
        - noted: operations: Create, Create Key Pair, Register, Derive Key, Locate, Get, Get Attributes, Get Attribute List, Activate, Revoke, Destroy, Query, Discover Versions, Encrypt, Decrypt, Sign, Signature Verify, MAC
        - noted: object types: 
        - noted: vendor: Some("PyKMIP 0.11.0 Software Server")
- <a id="check-5-extension-information"></a>**Extension Information**
    - *returned by Query Extension List*. Sent: Query with Query Extension List.
        - every configuration: not run: the server offers no Extension Information
    - *returned by Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: not run: the server offers no Extension Information
- <a id="check-5-data"></a>**Data**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
- <a id="check-5-data-length"></a>**Data Length**
    - *32 bytes*. Sent: RNG Retrieve (Data Length 32), twice.
        - every configuration: server refuses RNG Retrieve: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-5-signature-data"></a>**Signature Data**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - every configuration: server refuses Sign: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-5-mac-data"></a>**MAC Data**
    - *HMAC-SHA256*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
- <a id="check-5-nonce"></a>**Nonce**
    - *IV/Counter/Nonce given by the client*: pass. Sent: Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL.
- <a id="check-5-correlation-value"></a>**Correlation Value**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - every configuration: server refuses Hash (Init): Invalid Message: Error parsing request message. See server logs for more information.
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - every configuration: server refuses MAC (Init): Invalid Message: Error parsing request message. See server logs for more information.
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - every configuration: server refuses Encrypt (Init): Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-5-init-indicator"></a>**Init Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - every configuration: server refuses Hash (Init): Invalid Message: Error parsing request message. See server logs for more information.
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - every configuration: server refuses MAC (Init): Invalid Message: Error parsing request message. See server logs for more information.
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - every configuration: server refuses Encrypt (Init): Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-5-final-indicator"></a>**Final Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - every configuration: server refuses Hash (Init): Invalid Message: Error parsing request message. See server logs for more information.
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - every configuration: server refuses MAC (Init): Invalid Message: Error parsing request message. See server logs for more information.
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - every configuration: server refuses Encrypt (Init): Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-5-rng-parameters"></a>**RNG Parameters**
    - *returned by Query RNGs*. Sent: Query with Query RNGs.
        - every configuration: not run: the server offers no RNG Parameters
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
    - *AES-GCM with additional data*: pass. Sent: Register (AES-256); Encrypt (AES, GCM, Random IV, Additional Data); open with OpenSSL; Decrypt with the same Additional Data, then with other (must fail).
        - noted: Decrypt with other additional data: General Failure
- <a id="check-5-authenticated-encryption-tag"></a>**Authenticated Encryption Tag**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
### Transparent key structures

- <a id="check-6-symmetric-key"></a>**Symmetric Key**
    - *Register in this structure, Get in it and in Raw*. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key Format Type Transparent Symmetric Key).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *Get a key the server generated*. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from RAW to TRANSPARENT_SYMMETRIC_KEY is unsupported.
- <a id="check-6-dsa-private-key"></a>**DSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-6-dsa-public-key"></a>**DSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-6-rsa-private-key"></a>**RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from PKCS_8 to TRANSPARENT_RSA_PRIVATE_KEY is unsupported.
- <a id="check-6-rsa-public-key"></a>**RSA Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from PKCS_8 to TRANSPARENT_RSA_PRIVATE_KEY is unsupported.
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA Public Key).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-6-dh-private-key"></a>**DH Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-6-dh-public-key"></a>**DH Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-6-ec-private-key"></a>**EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-6-ec-public-key"></a>**EC Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
### Key format types

- <a id="check-7-symmetric-key-raw"></a>**Symmetric Key: Raw**
    - *the default format of Get*: pass. Sent: Create (AES-256); Get without Key Format Type.
    - *Get and Export asking for the format*. Sent: Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw).
        - every configuration: server refuses Export: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-7-symmetric-key-transparent-symmetric-key"></a>**Symmetric Key: Transparent Symmetric Key**
    - *Register in this structure, Get in it and in Raw*. Sent: Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key Format Type Transparent Symmetric Key).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *Get a key the server generated*. Sent: Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from RAW to TRANSPARENT_SYMMETRIC_KEY is unsupported.
- <a id="check-7-symmetric-key-opaque"></a>**Symmetric Key: Opaque**
    - *Get asking for the format*. Sent: Create (AES-256); Get (Key Format Type Opaque).
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from RAW to OPAQUE is unsupported.
- <a id="check-7-secret-data-raw"></a>**Secret Data: Raw**
    - *the default format of Get*. Sent: Register (Secret Data, Raw); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format Opaque, expected Raw
- <a id="check-7-secret-data-opaque"></a>**Secret Data: Opaque**
    - *Register in the format and Get*: pass. Sent: Register (Secret Data, Opaque key block); Get.
        - noted: returned as Opaque
- <a id="check-7-rsa-private-key-pkcs1"></a>**RSA Private Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected PKCS#1
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#1); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from PKCS_8 to PKCS_1 is unsupported.
    - *Register in the format and Get*. Sent: Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8).
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from PKCS_1 to PKCS_8 is unsupported.
- <a id="check-7-rsa-private-key-pkcs8"></a>**RSA Private Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: server refuses Export: Invalid Message: Error parsing request message. See server logs for more information.
    - *Register in the format and Get*: pass. Sent: Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8).
- <a id="check-7-rsa-private-key-transparent-rsa-private-key"></a>**RSA Private Key: Transparent RSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type Transparent RSA Private Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from PKCS_8 to TRANSPARENT_RSA_PRIVATE_KEY is unsupported.
- <a id="check-7-rsa-public-key-pkcs1"></a>**RSA Public Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected PKCS#1
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#1); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from X_509 to PKCS_1 is unsupported.
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, PKCS#1 RSAPublicKey); Get (X.509).
        - noted: the server refuses the public key in X.509: read as it gives it, PKCS#1
- <a id="check-7-rsa-public-key-pkcs8"></a>**RSA Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: not in this version: KMIP has PKCS#8 for private keys only (server refuses Get: Key Format Type Not Supported: Key format conversion from X_509 to PKCS_8 is unsupported.)
        - noted: the standard way: server refuses Get: Key Format Type Not Supported: Key format conversion from X_509 to PKCS_8 is unsupported.
    - *Register in the format and Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509).
        - every configuration: not in this version: KMIP has PKCS#8 for private keys only (server refuses Register: General Failure: Operation failed. See the server logs for more information.)
        - noted: the standard way: server refuses Register: General Failure: Operation failed. See the server logs for more information.
- <a id="check-7-rsa-public-key-transparent-rsa-public-key"></a>**RSA Public Key: Transparent RSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA Public Key).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent RSA Public Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from X_509 to TRANSPARENT_RSA_PUBLIC_KEY is unsupported.
- <a id="check-7-rsa-public-key-x509"></a>**RSA Public Key: X.509**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
        - every configuration: server refuses Export: Invalid Message: Error parsing request message. See server logs for more information.
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (the same).
- <a id="check-7-ec-private-key-transparent-ec-private-key"></a>**EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected Transparent EC Private Key
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type Transparent EC Private Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from PKCS_8 to TRANSPARENT_EC_PRIVATE_KEY is unsupported.
- <a id="check-7-ec-private-key-pkcs8"></a>**EC Private Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: server refuses Export: Invalid Message: Error parsing request message. See server logs for more information.
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (PKCS#8).
- <a id="check-7-ec-private-key-ecprivatekey"></a>**EC Private Key: ECPrivateKey**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type ECPrivateKey); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from PKCS_8 to EC_PRIVATE_KEY is unsupported.
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
        - every configuration: server refuses Register: General Failure: Operation failed. See the server logs for more information.
- <a id="check-7-ec-public-key-transparent-ec-public-key"></a>**EC Public Key: Transparent EC Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected Transparent EC Public Key
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent EC Public Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: Key format conversion from X_509 to TRANSPARENT_EC_PUBLIC_KEY is unsupported.
- <a id="check-7-ec-public-key-pkcs8"></a>**EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: not in this version: KMIP has PKCS#8 for private keys only (server refuses Get: Key Format Type Not Supported: Key format conversion from X_509 to PKCS_8 is unsupported.)
        - noted: the standard way: server refuses Get: Key Format Type Not Supported: Key format conversion from X_509 to PKCS_8 is unsupported.
    - *Register in the format and Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509).
        - every configuration: not in this version: KMIP has PKCS#8 for private keys only (server refuses Register: General Failure: Operation failed. See the server logs for more information.)
        - noted: the standard way: server refuses Register: General Failure: Operation failed. See the server logs for more information.
- <a id="check-7-ec-public-key-x509"></a>**EC Public Key: X.509**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
        - every configuration: server refuses Export: Invalid Message: Error parsing request message. See server logs for more information.
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (the same).
- <a id="check-7-dsa-private-key-transparent-dsa-private-key"></a>**DSA Private Key: Transparent DSA Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-7-dsa-public-key-transparent-dsa-public-key"></a>**DSA Public Key: Transparent DSA Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-7-certificate-x509"></a>**Certificate: X.509**
    - *Register and Get*: pass. Sent: Register (Certificate, X.509 DER); Get.
    - *Signature Verify with a registered certificate*. Sent: Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier (valid, then altered data).
        - every configuration: server refuses Signature Verify: Permission Denied: The requested signing key is not a public key. A public key must be specified.
- <a id="check-7-certificate-request-pkcs10"></a>**Certificate Request: PKCS#10**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-7-private-key-pkcs12"></a>**Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link); Get of the certificate it links to, which must be the one of the archive.
        - every configuration: server refuses Import: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-7-ml-kem-private-key-seed-private-key"></a>**ML-KEM Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: Seed Private Key).
        - every configuration: not in this version: ML-KEM-768 does not exist in KMIP 2.0
    - *registered*. Sent: Register (a private key of ML-KEM-768, Seed Private Key); Get (the same); if it does not leave the server, Encapsulate with its public key and Decapsulate with it.
        - every configuration: not in this version: ML-KEM-768 does not exist in KMIP 2.0
- <a id="check-7-ml-kem-private-key-pkcs8"></a>**ML-KEM Private Key: PKCS#8**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: PKCS#8).
        - every configuration: not in this version: ML-KEM-768 does not exist in KMIP 2.0
    - *registered*. Sent: Register (a private key of ML-KEM-768, PKCS#8); Get (the same); if it does not leave the server, Encapsulate with its public key and Decapsulate with it.
        - every configuration: not in this version: ML-KEM-768 does not exist in KMIP 2.0
- <a id="check-7-ml-kem-public-key-x509"></a>**ML-KEM Public Key: X.509**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the public key (Key Format Type: X.509).
        - every configuration: not in this version: ML-KEM-768 does not exist in KMIP 2.0
    - *registered*. Sent: Register (a public key of ML-KEM-768, X.509); Get (the same).
        - every configuration: not in this version: ML-KEM-768 does not exist in KMIP 2.0
- <a id="check-7-ml-dsa-private-key-seed-private-key"></a>**ML-DSA Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-DSA-65); Get the private key (Key Format Type: Seed Private Key).
        - every configuration: not in this version: ML-DSA-65 does not exist in KMIP 2.0
    - *registered*. Sent: Register (a private key of ML-DSA-65, Seed Private Key); Get (the same); if it does not leave the server, Sign with it and Signature Verify with its public key.
        - every configuration: not in this version: ML-DSA-65 does not exist in KMIP 2.0
- <a id="check-7-ml-dsa-private-key-pkcs8"></a>**ML-DSA Private Key: PKCS#8**
    - *generated by the server*. Sent: Create Key Pair (ML-DSA-65); Get the private key (Key Format Type: PKCS#8).
        - every configuration: not in this version: ML-DSA-65 does not exist in KMIP 2.0
    - *registered*. Sent: Register (a private key of ML-DSA-65, PKCS#8); Get (the same); if it does not leave the server, Sign with it and Signature Verify with its public key.
        - every configuration: not in this version: ML-DSA-65 does not exist in KMIP 2.0
- <a id="check-7-ml-dsa-public-key-x509"></a>**ML-DSA Public Key: X.509**
    - *generated by the server*. Sent: Create Key Pair (ML-DSA-65); Get the public key (Key Format Type: X.509).
        - every configuration: not in this version: ML-DSA-65 does not exist in KMIP 2.0
    - *registered*. Sent: Register (a public key of ML-DSA-65, X.509); Get (the same).
        - every configuration: not in this version: ML-DSA-65 does not exist in KMIP 2.0
- <a id="check-7-key-compression-type-ec-public-key-type-uncompressed"></a>**Key Compression Type: EC Public Key Type Uncompressed**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed).
        - every configuration: server refuses Get: Key Compression Type Not Supported: Key compression is not supported.
- <a id="check-7-key-compression-type-ec-public-key-type-x962-compressed-prime"></a>**Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
        - every configuration: server refuses Get: Key Compression Type Not Supported: Key compression is not supported.
### Algorithms: symmetric key generation (Create)

- <a id="check-8-aes-128"></a>**AES-128**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aes-192"></a>**AES-192**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 192); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aes-256"></a>**AES-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aes-512-for-xts"></a>**AES-512 (for XTS)**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-chacha20-256"></a>**ChaCha20-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic algorithm CryptographicAlgorithm.CHACHA20 is not a supported symmetric key algorithm.
- <a id="check-8-chacha20-poly1305-256"></a>**ChaCha20-Poly1305-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic algorithm CryptographicAlgorithm.CHACHA20_POLY1305 is not a supported symmetric key algorithm.
- <a id="check-8-hmac-sha1"></a>**HMAC-SHA1**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic algorithm CryptographicAlgorithm.HMAC_SHA1 is not a supported symmetric key algorithm.
- <a id="check-8-hmac-sha224"></a>**HMAC-SHA224**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA224, 224); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic algorithm CryptographicAlgorithm.HMAC_SHA224 is not a supported symmetric key algorithm.
- <a id="check-8-hmac-sha256"></a>**HMAC-SHA256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic algorithm CryptographicAlgorithm.HMAC_SHA256 is not a supported symmetric key algorithm.
- <a id="check-8-hmac-sha384"></a>**HMAC-SHA384**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA384, 384); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic algorithm CryptographicAlgorithm.HMAC_SHA384 is not a supported symmetric key algorithm.
- <a id="check-8-hmac-sha512"></a>**HMAC-SHA512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic algorithm CryptographicAlgorithm.HMAC_SHA512 is not a supported symmetric key algorithm.
- <a id="check-8-hmac-sha3-256"></a>**HMAC-SHA3-256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic algorithm CryptographicAlgorithm.HMAC_SHA3_256 is not a supported symmetric key algorithm.
- <a id="check-8-hmac-sha3-512"></a>**HMAC-SHA3-512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic algorithm CryptographicAlgorithm.HMAC_SHA3_512 is not a supported symmetric key algorithm.
- <a id="check-8-3des-168"></a>**3DES-168**
    - *Create and Get*. Sent: Create (Symmetric Key, 3DES, 168); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic length (168) is not valid for the cryptographic algorithm (TRIPLE_DES).
- <a id="check-8-camellia-256"></a>**Camellia-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, Camellia, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aria-256"></a>**ARIA-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ARIA, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic algorithm CryptographicAlgorithm.ARIA is not a supported symmetric key algorithm.
- <a id="check-8-sm4-128"></a>**SM4-128**
    - *Create and Get*. Sent: Create (Symmetric Key, SM4, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic algorithm CryptographicAlgorithm.SM4 is not a supported symmetric key algorithm.
- <a id="check-8-twofish-256"></a>**Twofish-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Twofish, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: The cryptographic algorithm CryptographicAlgorithm.TWOFISH is not a supported symmetric key algorithm.
- <a id="check-8-secret-data-create"></a>**Secret Data (Create)**
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - every configuration: server refuses Create: Invalid Field: Cannot create a SecretData object with the Create operation.
### Algorithms: key pairs (Create Key Pair)

- <a id="check-9-rsa-1024"></a>**RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-9-rsa-2048"></a>**RSA-2048**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-9-rsa-3072"></a>**RSA-3072**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 3072); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-9-rsa-4096"></a>**RSA-4096**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 4096); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-9-ec-p-192"></a>**EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-ec-p-224"></a>**EC P-224**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-ec-p-256"></a>**EC P-256**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
    - *ECDSA*. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
    - *ECDH*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
    - *EC, the curve implied by the length*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.EC) is not a supported asymmetric key algorithm.
- <a id="check-9-ec-p-384"></a>**EC P-384**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-ec-p-521"></a>**EC P-521**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-ec-secp256k1"></a>**EC secp256k1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-ec-brainpoolp256r1"></a>**EC brainpoolP256r1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve BRAINPOOLP256R1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-x25519"></a>**X25519**
    - *ECDH with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-x448"></a>**X448**
    - *ECDH with CURVE448*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-ed25519"></a>**Ed25519**
    - *Cryptographic Algorithm Ed25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.ED25519) is not a supported asymmetric key algorithm.
    - *Cryptographic Algorithm Ed25519 with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-ed448"></a>**Ed448**
    - *Cryptographic Algorithm Ed448*. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.ED448) is not a supported asymmetric key algorithm.
- <a id="check-9-dsa-2048"></a>**DSA-2048**
    - *DSA*. Sent: Create Key Pair (Cryptographic Algorithm DSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.DSA) is not a supported asymmetric key algorithm.
- <a id="check-9-dh-2048"></a>**DH-2048**
    - *DH*. Sent: Create Key Pair (Cryptographic Algorithm DH, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.DH) is not a supported asymmetric key algorithm.
- <a id="check-9-ml-kem-512"></a>**ML-KEM-512**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-512); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: not in this version: Cryptographic Algorithm ML-KEM-512 does not exist in KMIP 2.0
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x00000039); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-ml-kem-768"></a>**ML-KEM-768**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: not in this version: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.0
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-ml-kem-1024"></a>**ML-KEM-1024**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-1024); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: not in this version: Cryptographic Algorithm ML-KEM-1024 does not exist in KMIP 2.0
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003B); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-ml-dsa-44"></a>**ML-DSA-44**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-44); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: not in this version: Cryptographic Algorithm ML-DSA-44 does not exist in KMIP 2.0
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003C); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-ml-dsa-65"></a>**ML-DSA-65**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-ml-dsa-87"></a>**ML-DSA-87**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-87); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: not in this version: Cryptographic Algorithm ML-DSA-87 does not exist in KMIP 2.0
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003E); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-9-slh-dsa-sha2-128s"></a>**SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
### Algorithms and modes: Encrypt and Decrypt

- <a id="check-10-aes-gcm"></a>**AES-GCM**
    - *AES-128*: pass. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-192*: pass. Sent: Register (AES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, without Tag Length*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (AES, GCM, IV/Counter/Nonce, Tag Length 16), which must work; Encrypt (another IV/Counter/Nonce, no Tag Length): it is refused, or the ciphertext and the tag are those OpenSSL computes.
        - noted: refused with Invalid Field: KMIP 2.1 (4.16) says that it SHALL be provided
- <a id="check-10-aes-cbc-pkcs5-padding"></a>**AES-CBC (PKCS#5 padding)**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-128*: pass. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, no Padding Method: the server pads (the standard gives no default)*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Padding method is required.
- <a id="check-10-aes-cbc-no-padding"></a>**AES-CBC (no padding)**
    - *AES-256, Padding Method None*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CBC, Padding Method None, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Padding method 'PaddingMethod.NONE' is not supported.
- <a id="check-10-aes-ecb"></a>**AES-ECB**
    - *AES-256, Padding Method None*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method None, IV/Counter/Nonce of 0 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Padding method 'PaddingMethod.NONE' is not supported.
    - *AES-256, PKCS5*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode ECB, Padding Method PKCS5, IV/Counter/Nonce of 0 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-ctr"></a>**AES-CTR**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CTR, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-cfb"></a>**AES-CFB**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-ofb"></a>**AES-OFB**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode OFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-ccm"></a>**AES-CCM**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Cipher mode 'BlockCipherMode.CCM' is not a supported mode.
- <a id="check-10-aes-xts"></a>**AES-XTS**
    - *a 512-bit key*. Sent: Register (AES key of 512 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Cipher mode 'BlockCipherMode.XTS' is not a supported mode.
    - *a 256-bit key*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Cipher mode 'BlockCipherMode.XTS' is not a supported mode.
- <a id="check-10-aes-key-wrap-rfc-3394-as-a-mode-of-encrypt"></a>**AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Cipher mode 'BlockCipherMode.NIST_KEY_WRAP' is not a supported mode.
- <a id="check-10-aes-key-wrap-with-padding-rfc-5649-as-a-mode-of-encrypt"></a>**AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Cipher mode 'BlockCipherMode.AES_KEY_WRAP_PADDING' is not a supported mode.
- <a id="check-10-chacha20-poly1305"></a>**ChaCha20-Poly1305**
    - *a ChaCha20-Poly1305 key*. Sent: Register (ChaCha20Poly1305 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Encryption algorithm 'CryptographicAlgorithm.CHACHA20_POLY1305' is not a supported symmetric encryption algorithm.
    - *a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Encryption algorithm 'CryptographicAlgorithm.CHACHA20_POLY1305' is not a supported symmetric encryption algorithm.
- <a id="check-10-chacha20"></a>**ChaCha20**
    - *a 12-byte nonce (RFC 8439)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Encryption algorithm 'CryptographicAlgorithm.CHACHA20' is not a supported symmetric encryption algorithm.
    - *an 8-byte nonce (the original ChaCha20)*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Invalid Field: Encryption algorithm 'CryptographicAlgorithm.CHACHA20' is not a supported symmetric encryption algorithm.
- <a id="check-10-3des-cbc"></a>**3DES-CBC**
    - *a 192-bit key, PKCS5*. Sent: Register (3DES key of 168 bits); Activate; Encrypt (Cryptographic Algorithm 3DES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Register: General Failure: Operation failed. See the server logs for more information.
- <a id="check-10-rsa-oaep"></a>**RSA-OAEP**
    - *Hashing Algorithm SHA-1*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - every configuration: server refuses Encrypt: Invalid Message: Error parsing request message. See server logs for more information.
    - *Hashing Algorithm SHA-256*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - every configuration: server refuses Encrypt: Invalid Message: Error parsing request message. See server logs for more information.
    - *Hashing Algorithm SHA-384*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - every configuration: server refuses Encrypt: Invalid Message: Error parsing request message. See server logs for more information.
    - *Hashing Algorithm SHA-512*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - every configuration: server refuses Encrypt: Invalid Message: Error parsing request message. See server logs for more information.
    - *SHA-256, without Mask Generator Hashing Algorithm*. Sent: The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256.
        - every configuration: server refuses Encrypt: Permission Denied: The requested encryption key is not a symmetric key. Only symmetric encryption is currently supported.
- <a id="check-10-rsa-pkcs1-v15"></a>**RSA PKCS#1 v1.5**
    - *Padding Method PKCS1 v1.5*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - every configuration: server refuses Encrypt: Permission Denied: The requested encryption key is not a symmetric key. Only symmetric encryption is currently supported.
### Algorithms: Sign and Signature Verify

- <a id="check-11-rsassa-pss-sha-256"></a>**RSASSA-PSS, SHA-256**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Message: Error parsing request message. See server logs for more information.
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Message: Error parsing request message. See server logs for more information.
    - *without Mask Generator Hashing Algorithm*. Sent: The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256.
        - every configuration: server refuses Sign: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-11-rsassa-pss-sha-384"></a>**RSASSA-PSS, SHA-384**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-11-rsassa-pss-sha-512"></a>**RSASSA-PSS, SHA-512**
    - *Padding Method PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-11-rsa-pkcs1-v15-sha-1"></a>**RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-rsa-pkcs1-v15-sha-256"></a>**RSA PKCS#1 v1.5, SHA-256**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-256 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Field: For signing, a padding method must be specified.
- <a id="check-11-rsa-pkcs1-v15-sha-384"></a>**RSA PKCS#1 v1.5, SHA-384**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-384 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Field: For signing, a padding method must be specified.
- <a id="check-11-rsa-pkcs1-v15-sha-512"></a>**RSA PKCS#1 v1.5, SHA-512**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-512 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Field: For signing, a padding method must be specified.
- <a id="check-11-ecdsa-p-256-sha-256"></a>**ECDSA P-256, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Field: For signing, an RSA key must be used.
    - *Digital Signature Algorithm ECDSA with SHA256*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Field: For signing, an RSA key must be used.
    - *no Cryptographic Parameters*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Field: For signing, either a digital signature algorithm or a hash algorithm and a cryptographic algorithm must be specified.
- <a id="check-11-ecdsa-p-384-sha-384"></a>**ECDSA P-384, SHA-384**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Field: For signing, an RSA key must be used.
    - *Digital Signature Algorithm ECDSA with SHA384*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Field: For signing, an RSA key must be used.
- <a id="check-11-ecdsa-p-521-sha-512"></a>**ECDSA P-521, SHA-512**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Field: For signing, an RSA key must be used.
    - *Digital Signature Algorithm ECDSA with SHA512*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Field: For signing, an RSA key must be used.
- <a id="check-11-ecdsa-secp256k1-sha-256"></a>**ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Invalid Field: For signing, an RSA key must be used.
- <a id="check-11-ed25519"></a>**Ed25519**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.ED25519) is not a supported asymmetric key algorithm.
- <a id="check-11-ed448"></a>**Ed448**
    - *a pair the server generates*. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.ED448) is not a supported asymmetric key algorithm.
- <a id="check-11-digested-data-rsassa-pss-sha-256"></a>**Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: server refuses Sign: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-11-digested-data-rsa-pkcs1-v15-sha-256"></a>**Digested Data (RSA PKCS#1 v1.5, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: server refuses Sign: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-11-digested-data-ecdsa-p-256-sha-256"></a>**Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: server refuses Sign: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-11-ml-dsa-65"></a>**ML-DSA-65**
    - *by name*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - every configuration: not in this version: Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.0
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
    - *with a Context String*. Sent: Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context String (valid), then with another.
        - every configuration: not in this version: Context String does not exist in KMIP 2.0
- <a id="check-11-slh-dsa-sha2-128s"></a>**SLH-DSA-SHA2-128s**
    - *by name*. Sent: Create Key Pair (SLH-DSA-SHA2-128s); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - every configuration: not in this version: Cryptographic Algorithm SLH-DSA-SHA2-128s does not exist in KMIP 2.0
    - *by the KMIP 3.0 value, in this version's message*. Sent: Create Key Pair (SLH-DSA-SHA2-128s); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
### Algorithms: MAC and MAC Verify

- <a id="check-12-hmac-md5"></a>**HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-12-hmac-sha1"></a>**HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-12-hmac-sha224"></a>**HMAC-SHA224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-12-hmac-sha256"></a>**HMAC-SHA256**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-12-hmac-sha384"></a>**HMAC-SHA384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-12-hmac-sha512"></a>**HMAC-SHA512**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-12-hmac-sha3-224"></a>**HMAC-SHA3-224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.HMAC_SHA3_224) is not a supported for a MAC operation.
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.HMAC_SHA3_224) is not a supported for a MAC operation.
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.HMAC_SHA3_224) is not a supported for a MAC operation.
- <a id="check-12-hmac-sha3-256"></a>**HMAC-SHA3-256**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.HMAC_SHA3_256) is not a supported for a MAC operation.
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.HMAC_SHA3_256) is not a supported for a MAC operation.
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.HMAC_SHA3_256) is not a supported for a MAC operation.
- <a id="check-12-hmac-sha3-384"></a>**HMAC-SHA3-384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.HMAC_SHA3_384) is not a supported for a MAC operation.
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.HMAC_SHA3_384) is not a supported for a MAC operation.
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.HMAC_SHA3_384) is not a supported for a MAC operation.
- <a id="check-12-hmac-sha3-512"></a>**HMAC-SHA3-512**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.HMAC_SHA3_512) is not a supported for a MAC operation.
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.HMAC_SHA3_512) is not a supported for a MAC operation.
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Invalid Field: The cryptographic algorithm (CryptographicAlgorithm.HMAC_SHA3_512) is not a supported for a MAC operation.
- <a id="check-12-aes-cmac"></a>**AES-CMAC**
    - *AES-128*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *AES-192*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
    - *AES-256*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC Verify: Invalid Message: Error parsing request message. See server logs for more information.
### Algorithms: Hash

- <a id="check-13-md5"></a>**MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-13-sha-1"></a>**SHA-1**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-13-sha-224"></a>**SHA-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-13-sha-256"></a>**SHA-256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-13-sha-384"></a>**SHA-384**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-13-sha-512"></a>**SHA-512**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-13-sha-512224"></a>**SHA-512/224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-13-sha-512256"></a>**SHA-512/256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-13-sha3-224"></a>**SHA3-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-13-sha3-256"></a>**SHA3-256**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-13-sha3-384"></a>**SHA3-384**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-13-sha3-512"></a>**SHA3-512**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-13-ripemd-160"></a>**RIPEMD-160**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Invalid Message: Error parsing request message. See server logs for more information.
### Algorithms: Derive Key

- <a id="check-14-pbkdf2-sha-1"></a>**PBKDF2, SHA-1**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- <a id="check-14-pbkdf2-sha-256"></a>**PBKDF2, SHA-256**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- <a id="check-14-pbkdf2-sha-512"></a>**PBKDF2, SHA-512**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- <a id="check-14-hkdf-sha-256"></a>**HKDF, SHA-256**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Invalid Field: Derivation method 'DerivationMethod.HKDF' is not a supported key derivation method.
- <a id="check-14-hkdf-sha-512"></a>**HKDF, SHA-512**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Invalid Field: Derivation method 'DerivationMethod.HKDF' is not a supported key derivation method.
- <a id="check-14-hash-sha-256"></a>**HASH, SHA-256**
    - *the hash of the base key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the first 16 bytes of SHA-256 of the key.
- <a id="check-14-hmac-sha-256"></a>**HMAC, SHA-256**
    - *HMAC of the Derivation Data under the base key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC.
        - every configuration: wrong result: the derived key is not the truncated HMAC of the derivation data
- <a id="check-14-encrypt"></a>**ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Invalid Field: Padding method is required.
- <a id="check-14-nist-800-108-c"></a>**NIST 800-108-C**
    - *from an AES-256 key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key.
- <a id="check-14-nist-800-108-f"></a>**NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Invalid Field: Derivation method 'DerivationMethod.NIST800_108_F' is not a supported key derivation method.
- <a id="check-14-nist-800-108-dpi"></a>**NIST 800-108-DPI**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Invalid Field: Derivation method 'DerivationMethod.NIST800_108_DPI' is not a supported key derivation method.
- <a id="check-14-asymmetric-key"></a>**Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare; the same from the first side with a third pair, which must give another key.
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-14-aws-signature-version-4"></a>**AWS Signature Version 4**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, SHA-256, Derivation Data: a date, a region and a service; AES-128); Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Invalid Message: Error parsing request message. See server logs for more information.
### Algorithms: key wrapping (Get, Export, Register, Import)

- <a id="check-15-aes-key-wrap-rfc-3394"></a>**AES Key Wrap (RFC 3394)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Register: Invalid Field: The Cryptographic Parameters attribute is unsupported.
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Register: Invalid Field: The Cryptographic Parameters attribute is unsupported.
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: server refuses Import: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-15-aes-key-wrap-with-padding-rfc-5649"></a>**AES Key Wrap with Padding (RFC 5649)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Register: Invalid Field: The Cryptographic Parameters attribute is unsupported.
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Register: Invalid Field: The Cryptographic Parameters attribute is unsupported.
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: server refuses Import: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-15-aes-gcm"></a>**AES-GCM**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Register: Invalid Field: The Cryptographic Parameters attribute is unsupported.
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Register: Invalid Field: The Cryptographic Parameters attribute is unsupported.
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: server refuses Import: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-15-rsa-oaep"></a>**RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *Get wrapped (SHA-1); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-15-rsa-pkcs1-v15"></a>**RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Register: Invalid Field: The Cryptographic Parameters attribute is unsupported.
- <a id="check-15-wrapped-for-a-cloud-rsa-oaep-then-rfc-5649"></a>**Wrapped for a cloud (RSA-OAEP, then RFC 5649)**
    - *a private key, PKCS#8; unwrap with OpenSSL*. Sent: Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES Key Wrap with Padding); unwrap both with OpenSSL.
        - every configuration: server refuses Wrap for a cloud: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-15-encoding-option-ttlv-encoding"></a>**Encoding Option: TTLV Encoding**
    - *Get wrapped, Encoding Option TTLV Encoding*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV.
        - every configuration: server refuses Register: Invalid Field: The Cryptographic Parameters attribute is unsupported.
    - *Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)*. Sent: Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV.
        - every configuration: server refuses Register: Invalid Field: The Cryptographic Parameters attribute is unsupported.
- <a id="check-15-wrapping-method-macsign"></a>**Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information, No Encoding); compare the key and the MAC with OpenSSL.
        - every configuration: server refuses Register: Invalid Field: The Cryptographic Parameters attribute is unsupported.
### Attributes

- <a id="check-16-activation-date"></a>**Activation Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Field: The Activation Date attribute is unsupported.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ActivationDate(4102444800)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
    - *set by the server: Activation Date after Create (AES-256); Activate*. Sent: Create (AES-256); Activate; Get Attributes (Activation Date).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *a date in the past at Create makes the key Active*. Sent: Create (AES-256, Activation Date in the past); Get Attributes (State).
        - every configuration: server refuses Create: Invalid Field: The Activation Date attribute is unsupported.
- <a id="check-16-alternative-name"></a>**Alternative Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-always-sensitive"></a>**Always Sensitive**
    - *set by the server: Always Sensitive after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Always Sensitive).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *true for a key created sensitive*. Sent: Create (AES-256, Sensitive true); Get Attributes (Always Sensitive).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-application-specific-information"></a>**Application Specific Information**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Get Attributes (the attribute).
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-archive-date"></a>**Archive Date**
    - *set by the server: Archive Date after Archive*. Sent: Create (AES-256); Archive; Get Attributes (Archive Date).
        - every configuration: server refuses Archive: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-certificate-attributes"></a>**Certificate Attributes**
    - *set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Subject CN).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Issuer CN).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *set by the server: Certificate Subject CN after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Subject CN).
        - every configuration: server refuses Certify a certificate request: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-certificate-length"></a>**Certificate Length**
    - *set by the server: Certificate Length after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Length).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *set by the server: Certificate Length after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Length).
        - every configuration: server refuses Certify a certificate request: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-certificate-type"></a>**Certificate Type**
    - *set by the server: Certificate Type after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Type).
        - every configuration: server refuses Certify a certificate request: Invalid Message: Error parsing request message. See server logs for more information.
    - *set by the server: Certificate Type after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Type).
        - noted: the server's value: CertificateType(X509)
- <a id="check-16-certify-counter"></a>**Certify Counter**
    - *0 for a key never used*. Sent: Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the public key.
        - every configuration: not in this version: Certify Counter does not exist in KMIP 2.0
- <a id="check-16-comment"></a>**Comment**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Comment("a comment by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-compromise-date"></a>**Compromise Date**
    - *set by the server: Compromise Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Date).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-compromise-occurrence-date"></a>**Compromise Occurrence Date**
    - *set by the server: Compromise Occurrence Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Occurrence Date).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-contact-information"></a>**Contact Information**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Field: The Contact Information attribute is unsupported.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ContactInformation("kmipkit-interop@example.com")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-credential-link"></a>**Credential Link**
    - *set by the client when a user is created*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Credential Link).
        - every configuration: not in this version: Credential Link does not exist in KMIP 2.0
- <a id="check-16-cryptographic-algorithm"></a>**Cryptographic Algorithm**
    - *set by the server: Cryptographic Algorithm after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Algorithm).
        - noted: the server's value: CryptographicAlgorithm(Aes)
- <a id="check-16-cryptographic-domain-parameters"></a>**Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-cryptographic-length"></a>**Cryptographic Length**
    - *set by the server: Cryptographic Length after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Length).
        - noted: the server's value: CryptographicLength(256)
- <a id="check-16-cryptographic-parameters"></a>**Cryptographic Parameters**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Field: The Cryptographic Parameters attribute is unsupported.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-cryptographic-usage-mask"></a>**Cryptographic Usage Mask**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Get Attributes (the attribute).
- <a id="check-16-deactivation-date"></a>**Deactivation Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Field: The Deactivation Date attribute is unsupported.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (DeactivationDate(4102531200)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
    - *set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Deactivation Date).
        - every configuration: server refuses Get Attributes: Item Not Found: Could not locate object: 616
        - noted: the standard way: server refuses Get Attributes: Item Not Found: Could not locate object: 615
- <a id="check-16-deactivation-reason"></a>**Deactivation Reason**
    - *set by the server: the one Deactivate gave*. Sent: Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason).
        - every configuration: not in this version: Deactivation Reason does not exist in KMIP 2.0
- <a id="check-16-decrypt-counter"></a>**Decrypt Counter**
    - *0 for a key never used*. Sent: Create (AES-256); Get Attributes (Decrypt Counter).
        - every configuration: not in this version: Decrypt Counter does not exist in KMIP 2.0
- <a id="check-16-description"></a>**Description**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Description("a description by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-destroy-date"></a>**Destroy Date**
    - *set by the server: Destroy Date after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Destroy Date).
        - every configuration: server refuses Get Attributes: Item Not Found: Could not locate object: 618
        - noted: the standard way: server refuses Get Attributes: Item Not Found: Could not locate object: 617
- <a id="check-16-digest"></a>**Digest**
    - *set by the server: Digest after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Digest).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-digest-of-the-key-material"></a>**Digest: of the Key Material**
    - *AES-256*. Sent: Create; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *RSA-2048, the private key*. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *RSA-2048, the public key*. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *EC P-256, the private key*. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
    - *EC P-256, the public key*. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-digital-signature-algorithm"></a>**Digital Signature Algorithm**
    - *set by the server: Digital Signature Algorithm after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Digital Signature Algorithm).
        - every configuration: server refuses Certify a certificate request: Invalid Message: Error parsing request message. See server logs for more information.
    - *set by the server: Digital Signature Algorithm after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Digital Signature Algorithm).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-encrypt-counter"></a>**Encrypt Counter**
    - *goes up with each Encrypt*. Sent: Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes (Encrypt Counter) before and after each: 0, 1, 2.
        - every configuration: not in this version: Encrypt Counter does not exist in KMIP 2.0
- <a id="check-16-extractable"></a>**Extractable**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Extractable(false)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *set by the server: Extractable after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Extractable).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *a key that is not extractable is not returned*. Sent: Create (AES-256, Extractable false); Create (AES-256); Get of the second, which must work; Get of the first, which must fail.
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-fresh"></a>**Fresh**
    - *set by the server: Fresh after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Fresh).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *false once the key has been returned*. Sent: Create (AES-256); Get; Get Attributes (Fresh).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-group-link"></a>**Group Link**
    - *set by the client when a key is created*. Sent: Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link).
        - every configuration: not in this version: Group Link does not exist in KMIP 2.0
- <a id="check-16-initial-date"></a>**Initial Date**
    - *set by the server: Initial Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Initial Date).
        - noted: the server's value: InitialDate(1798643439)
- <a id="check-16-key-format-type"></a>**Key Format Type**
    - *set by the server: Key Format Type after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Key Format Type).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-key-value-location"></a>**Key Value Location**
    - *set by the server: Key Value Location after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Location).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-key-value-present"></a>**Key Value Present**
    - *set by the server: Key Value Present after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Present).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-last-change-date"></a>**Last Change Date**
    - *set by the server: Last Change Date after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Last Change Date).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-lease-time"></a>**Lease Time**
    - *set by the server: Lease Time after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Lease Time).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-link"></a>**Link**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
    - *set by the server: Link after Certify (of a public key the server holds)*. Sent: Certify (of a public key the server holds); Get Attributes (Link).
        - every configuration: server refuses Certify: Invalid Message: Error parsing request message. See server logs for more information.
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-name"></a>**Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })); Get Attributes (the attribute).
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-never-extractable"></a>**Never Extractable**
    - *set by the server: Never Extractable after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Never Extractable).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *true for a key created not extractable*. Sent: Create (AES-256, Extractable false); Get Attributes (Never Extractable).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-nist-key-type"></a>**NIST Key Type**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-nist-security-category"></a>**NIST Security Category**
    - *3, for ML-DSA-65*. Sent: Create Key Pair (ML-DSA-65, NIST Security Category 3 for the private key); Get Attributes (NIST Security Category) of the private key.
        - every configuration: not in this version: NIST Security Category does not exist in KMIP 2.0
- <a id="check-16-object-class"></a>**Object Class**
    - *User, for a key created without it*. Sent: Create (AES-256); Get Attributes (Object Class).
        - every configuration: not in this version: Object Class does not exist in KMIP 2.0
- <a id="check-16-object-group"></a>**Object Group**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Get Attributes (the attribute).
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ObjectGroup("kmipkit-interop-group")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-object-type"></a>**Object Type**
    - *set by the server: Object Type after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Object Type).
        - noted: the server's value: ObjectType(SymmetricKey)
- <a id="check-16-opaque-data-type"></a>**Opaque Data Type**
    - *set by the server: Opaque Data Type after Register (Opaque Object)*. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-original-creation-date"></a>**Original Creation Date**
    - *set by the server: Original Creation Date after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Original Creation Date).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-pkcs12-friendly-name"></a>**PKCS#12 Friendly Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Pkcs12FriendlyName("kmipkit-interop-friendly")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-process-start-date"></a>**Process Start Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Field: The Process Start Date attribute is unsupported.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProcessStartDate(4102448400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-protect-stop-date"></a>**Protect Stop Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Field: The Protect Stop Date attribute is unsupported.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectStopDate(4102452000)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-protection-level"></a>**Protection Level**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionLevel(High)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-protection-period"></a>**Protection Period**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionPeriod(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-protection-storage-mask"></a>**Protection Storage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, Protection Storage Masks: Software, Hardware); Get Attributes (the attribute).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-quantum-safe"></a>**Quantum Safe**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (QuantumSafe(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-random-number-generator"></a>**Random Number Generator**
    - *set by the server: Random Number Generator after Create (AES-256)*. Sent: Create (AES-256); Get Attributes (Random Number Generator).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-revocation-reason"></a>**Revocation Reason**
    - *set by the server: Revocation Reason after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Revocation Reason).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-rotate-automatic"></a>**Rotate Automatic**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Get Attributes (the attribute).
        - every configuration: not in this version: Rotate Automatic does not exist in KMIP 2.0
- <a id="check-16-rotate-date"></a>**Rotate Date**
    - *set by the server: Rotate Date after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Date).
        - every configuration: not in this version: Rotate Date does not exist in KMIP 2.0
- <a id="check-16-rotate-generation"></a>**Rotate Generation**
    - *set by the server: Rotate Generation after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Generation).
        - every configuration: not in this version: Rotate Generation does not exist in KMIP 2.0
- <a id="check-16-rotate-interval"></a>**Rotate Interval**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Get Attributes (the attribute).
        - every configuration: not in this version: Rotate Interval does not exist in KMIP 2.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateInterval(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: not in this version: Rotate Interval does not exist in KMIP 2.0
- <a id="check-16-rotate-latest"></a>**Rotate Latest**
    - *set by the server: Rotate Latest after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest).
        - every configuration: not in this version: Rotate Latest does not exist in KMIP 2.0
    - *not true on the key that was replaced*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of each key.
        - every configuration: not in this version: Rotate Latest does not exist in KMIP 2.0
- <a id="check-16-rotate-name"></a>**Rotate Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Get Attributes (the attribute).
        - every configuration: not in this version: Rotate Name does not exist in KMIP 2.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: not in this version: Rotate Name does not exist in KMIP 2.0
    - *written as a Text String, as KMIP 3.0 writes it*. Sent: Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand.
        - every configuration: not in this version: Rotate Name does not exist in KMIP 2.0
- <a id="check-16-rotate-offset"></a>**Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - every configuration: not in this version: Rotate Offset does not exist in KMIP 2.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: not in this version: Rotate Offset does not exist in KMIP 2.0
- <a id="check-16-sensitive"></a>**Sensitive**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Sensitive(true)); Get Attributes (the attribute).
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Sensitive(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
    - *set by the server: Sensitive after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Sensitive).
        - noted: the server's value: Sensitive(false)
    - *a sensitive key is not returned in the clear*. Sent: Create (AES-256, Sensitive true); Create (AES-256); Get of the second, which must work; Get of the first, which must fail.
        - every configuration: wrong result: Get returns Symmetric Key with a Raw key block
- <a id="check-16-short-unique-identifier"></a>**Short Unique Identifier**
    - *set by the server, as the library reads it*. Sent: Create (AES-256); Get Attributes (Short Unique Identifier).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
    - *set by the server, accepting a Text String where the standard has a Byte String*. Sent: Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand.
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-sign-counter"></a>**Sign Counter**
    - *goes up with each Sign*. Sent: Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter) before and after: 0, 1.
        - every configuration: not in this version: Sign Counter does not exist in KMIP 2.0
- <a id="check-16-signature-verify-counter"></a>**Signature Verify Counter**
    - *goes up with each Signature Verify*. Sent: Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once (Valid); Get Attributes (Signature Verify Counter) before and after: 0, 1.
        - every configuration: not in this version: Signature Verify Counter does not exist in KMIP 2.0
- <a id="check-16-state"></a>**State**
    - *set by the server: State after Create (AES-256); Activate*: pass. Sent: Create (AES-256); Activate; Get Attributes (State).
        - noted: the server's value: State(Active)
    - *set by the server: State after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (State).
        - every configuration: server refuses Get Attributes: Item Not Found: Could not locate object: 646
        - noted: the standard way: server refuses Get Attributes: Item Not Found: Could not locate object: 645
- <a id="check-16-unique-identifier"></a>**Unique Identifier**
    - *set by the server: Unique Identifier after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Unique Identifier).
        - noted: the server's value: UniqueIdentifier(Id("647"))
- <a id="check-16-usage-limits"></a>**Usage Limits**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *the count goes down with use*. Sent: Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) three times; Get Attributes (Usage Limits).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-vendor-attribute"></a>**Vendor Attribute**
    - *a vendor attribute, set with Create and read back*. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: [AttributeValue: (hidden)] })); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: Error parsing request message. See server logs for more information.
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: [AttributeValue: (hidden)] })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-16-x509-certificate-identifier"></a>**X.509 Certificate Identifier**
    - *set by the server: X.509 Certificate Identifier after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Identifier).
        - every configuration: server refuses Certify a certificate request: Invalid Message: Error parsing request message. See server logs for more information.
    - *set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Identifier).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-x509-certificate-issuer"></a>**X.509 Certificate Issuer**
    - *set by the server: X.509 Certificate Issuer after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Issuer).
        - every configuration: server refuses Certify a certificate request: Invalid Message: Error parsing request message. See server logs for more information.
    - *set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Issuer).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-16-x509-certificate-subject"></a>**X.509 Certificate Subject**
    - *set by the server: X.509 Certificate Subject after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Subject).
        - every configuration: server refuses Certify a certificate request: Invalid Message: Error parsing request message. See server logs for more information.
    - *set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Subject).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
### What each KMIP version defines

- <a id="check-17-query-operations-only-operations-of-the-version"></a>**Query Operations: only operations of the version**
    - *the answer in this version*: pass. Sent: Query (Query Operations).
        - noted: 18 operations listed
- <a id="check-17-query-objects-only-object-types-of-the-version"></a>**Query Objects: only object types of the version**
    - *the answer in this version*. Sent: Query (Query Objects).
        - every configuration: wrong result: no object types
        - noted: 0 object types listed
- <a id="check-17-get-attributes-every-attribute-as-the-version-defines-it"></a>**Get Attributes: every attribute as the version defines it**
    - *all those of a symmetric key*: pass. Sent: Create (AES-256); Get Attributes with no Attribute Reference.
        - noted: 9 attributes read
- <a id="check-17-links-link-20-21-an-attribute-for-each-type-30"></a>**Links: Link (2.0, 2.1), an attribute for each type (3.0)**
    - *between the keys of a pair*. Sent: Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other).
        - every configuration: transport error at Get Attributes: KMIPKit: the server did not answer in time
- <a id="check-17-groups-object-group-20-21-group-link-30"></a>**Groups: Object Group (2.0, 2.1), Group Link (3.0)**
    - *Locate finds the objects of a group*: pass. Sent: Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group).
- <a id="check-17-unique-identifier-a-name-reference-30"></a>**Unique Identifier: a Name Reference (3.0)**
    - *Get of an object by its Name*. Sent: Create (AES-256, Name); Get (Unique Identifier: a Name Reference).
        - every configuration: not in this version: Name Reference does not exist in KMIP 2.0
### Changing keys and algorithms: what the server does by itself

- <a id="check-18-re-key-the-name-moves-to-the-new-key"></a>**Re-key: the Name moves to the new key**
    - *an Active AES key with a Name*. Sent: Create (with a Name); Activate; Re-key; Get Attributes (Name) of both.
        - every configuration: server refuses Re-key: Operation Not Supported: Rekey operation is not supported by the server.
- <a id="check-18-re-key-the-old-key-still-decrypts"></a>**Re-key: the old key still decrypts**
    - *what it encrypted before*. Sent: Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt with it.
        - every configuration: server refuses Re-key: Operation Not Supported: Rekey operation is not supported by the server.
- <a id="check-18-re-key-a-new-cryptographic-length"></a>**Re-key: a new Cryptographic Length**
    - *AES-128 to AES-256*. Sent: Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the new key.
        - every configuration: server refuses Re-key: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-18-locate-by-name-and-state-the-key-in-use-after-re-key"></a>**Locate by Name and State: the key in use after Re-key**
    - *Name and State Active*. Sent: Create (with a Name); Activate; Re-key; Locate (Name, State Active).
        - every configuration: server refuses Re-key: Operation Not Supported: Rekey operation is not supported by the server.
- <a id="check-18-locate-by-rotate-name-and-rotate-latest"></a>**Locate by Rotate Name and Rotate Latest**
    - *after Re-key*. Sent: Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; Re-key; Locate (Rotate Name, Rotate Latest true).
        - every configuration: not in this version: Rotate Name does not exist in KMIP 2.0
- <a id="check-18-batch-decrypt-with-ephemeral-then-encrypt-of-its-output"></a>**Batch: Decrypt with Ephemeral, then Encrypt of its output**
    - *from one AES key to another*. Sent: Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the output of the Decrypt) with another; Decrypt with that one.
        - every configuration: server refuses Batch: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-18-replacement-links-written-by-the-client"></a>**Replacement links written by the client**
    - *Replacement Object and Replaced Object*. Sent: Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: Replaced Object) to the second; Get Attributes (Link).
        - every configuration: server refuses Add Attribute: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-18-rotate-automatic-a-short-interval-rotates-the-key"></a>**Rotate Automatic: a short interval rotates the key**
    - *Rotate Interval of 3 seconds, 4 seconds later*. Sent: Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; Get Attributes (Link: Replacement Object, Rotate Generation) of it and of each replacement.
        - every configuration: not in this version: Rotate Automatic does not exist in KMIP 2.0
- <a id="check-18-quantum-safe-aes-128-for-13-years-is-refused-qs-m-2"></a>**Quantum Safe: AES-128 for 13 years is refused (QS-M-2)**
    - *Protection Level High, Protection Period 409968000 seconds, Quantum Safe true*. Sent: Create (AES-128, Protection Level High, Protection Period 13 years), which must work; the same with Quantum Safe true: the test case QS-M-2 expects Operation Failed.
        - every configuration: server refuses Create without Quantum Safe: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-18-opaque-object-last-change-date-follows-a-change"></a>**Opaque Object: Last Change Date follows a change**
    - *a Name added*. Sent: Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add Attribute (Name); Get Attributes (Last Change Date).
        - every configuration: server refuses Register: Invalid Message: Error parsing request message. See server logs for more information.
- <a id="check-18-protect-stop-date-past-it-encrypt-is-refused"></a>**Protect Stop Date: past it, Encrypt is refused**
    - *5 seconds after Create, 7 seconds later*. Sent: Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt.
        - every configuration: server refuses Create: Invalid Field: The Protect Stop Date attribute is unsupported.
- <a id="check-18-set-constraints-a-create-outside-them-is-refused"></a>**Set Constraints: a Create outside them is refused**
    - *symmetric keys of 256 bits only*. Sent: Create (AES-128), which must work; Get Constraints; Set Constraints (Object Types: Symmetric Key; Attributes: Cryptographic Length 256); Create (AES-128); Create (AES-256); Set Constraints (those of before, none or else empty); Get Constraints.
        - every configuration: not run: needs --server-settings
- <a id="check-18-application-specific-information-two-instances-in-one-create"></a>**Application Specific Information: two instances in one Create**
    - *two namespaces*. Sent: Create (AES-256, two Application Specific Information); Get Attributes.
        - every configuration: server refuses Create: Invalid Field: Attribute index missing from multivalued attribute.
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
    - *an Active AES key with one*. Sent: Create (Application Specific Information); Activate; Re-key; Get Attributes of the new key.
        - every configuration: server refuses Re-key: Operation Not Supported: Rekey operation is not supported by the server.

<!-- End of the list of the report. -->
