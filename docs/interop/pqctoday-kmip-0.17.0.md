# PQCToday KMIP server 0.17.0

| | |
|---|---|
| Server | `pqctoday-kmip` 0.17.0, the KMIP 3.0 server of PQCToday ([`pqctoday-org/pqctoday-hsm`](https://github.com/pqctoday-org/pqctoday-hsm/tree/main/kmip), commit `e8ee385`), built from its sources: a server for post-quantum algorithms on a PKCS#11 engine of its own, everything kept in memory, mutual TLS. A laboratory server, not a product. |
| When | 2026-12-27, with KMIPKit 1.5.0. First on 2026-12-12. |
| KMIP versions | 3.0 only (the Committee Specification Draft 02, the same text as the library's) |
| Transports and encodings | TTLV over TLS 1.3. The server offers no KMIP over HTTPS, JSON or XML, and no TLS 1.2. |
| Checks | 614 of the suite `kmip`. Another 11 are not in KMIP 3.0, and 3 were not run. |
| Pass | 319, all with the library as it is by default |
| Do not pass | 295. Most are algorithms and formats the server does not offer and refuses cleanly (it keeps private keys in its engine, and has no EC); the rest are the discrepancies below. |
| Defects of the library found | None. The runs found defects of the verifications themselves, all fixed: they are listed after the differences. |

Below the tables: [the differences](#the-differences), each with whose it is,
and the defects the runs found in the verifications; and
[every check](#every-check).

What this says about the library:

- It is the second real server that speaks KMIP 3.0 to the library, and the
  first that speaks nothing else. The runs needed no change of the library,
  and no setting: every check that passes, passes the standard way.
- **The server closes the connection after each answer** (P1). A program
  uses `Connection::PerRequest`
  ([connections](../connections.md#persistent-or-one-connection-per-request)).
  The default works too, since the library looks at whether the connection
  was closed before it writes a request, and opens another: on 2026-12-22 the
  whole verification, in Rust, gave the same with it, and one check more
  passed (P35).
  But a request written just before the server closes is lost, and one that
  changes something is then not sent again.
- Of the post-quantum algorithms, *Encapsulate* and *Decapsulate* with
  ML-KEM-768 and *Sign* and *Signature Verify* with ML-DSA-65 pass, and so do
  the key pairs of ML-KEM, ML-DSA and SLH-DSA: 24 of the 40 checks of the suite
  `post-quantum`. The server gives their public keys only as their bytes, the
  format *Raw*. It registers a key of
  ML-KEM or ML-DSA only in the raw format: not in PKCS#8, X.509 or *Seed
  Private Key*.
- What is new in KMIPKit 1.2.0 works, tried on 2026-12-22. The four checks of
  envelope encryption (*Envelope: ...*) are new and pass; no other row
  changed. By hand: `kmipkit rewrap-all` of 150 files, interrupted and
  resumed; the inventory as text, JSON, CSV and CBOM; the metrics and traces,
  the encrypted columns of a database, with the KMS key changed, and the
  post-quantum examples, in each language that has them. Of the 98 runs of
  examples of crypto-agility and envelopes, 91 end well; the seven that do
  not are one example, a policy kept on the KMS and replaced, in each
  language ([P36](#p36-register-refuses-the-name-of-a-destroyed-object)).
- Private keys stay in the server's engine: *Get* of one is refused (*Not
  Extractable*).
- Crypto-agility: the recipes, the rules, the rotation and migration of a key
  and the two signatures pass. The server keeps one *Application Specific
  Information* for each object, which the mark of the policies may need to share
  ([P31](#p31-one-application-specific-information-for-each-object)), and
  returns a plaintext it is asked to keep
  ([P32](#p32-ephemeral-is-not-followed)). It neither rotates keys on its own
  nor enforces the *Constraints* it is given.
- The differences have not been reported to PQCToday.

**Note of 2026-12-27.** What changed from the run of 2026-12-22, with the same
server, and why:

| What | Before | Now | Why |
|---|---|---|---|
| Key pairs of X25519, X448, Ed25519, Ed448, ML-KEM, ML-DSA and SLH-DSA; a signature of Ed25519 and of Ed448 | ❌ | ✅ | The verification asked for the public key in PKCS#8, a format of private keys. It asks for X.509 now and, if it is refused, reads the bytes that the server gives |
| An RSA public key registered in X.509, in PKCS#1 or in its transparent structure, and an EC one in X.509 | ❌ | ✅ | The same |
| Key pairs of RSA, and a signature with RSASSA-PSS | Refused | ❌ | The same, and the bytes of an RSA key are in a layout of the server's own ([P37](#p37-a-raw-rsa-public-key-has-a-layout-of-its-own)) |
| *Revoke* for *Cessation of Operation* | ✅ | ❌ | The verification expects what KMIP 3.0 says of *Revoke* ([P38](#p38-revoke-for-another-reason-than-a-compromise)) |
| The group X25519MLKEM768 alone | ❌ | ✅ | The verification ([P35](#p35-the-group-of-a-closed-connection)) |
| AES-GCM with additional data | ❌ | ✅ | The verification gives the *Tag Length*, which KMIP asks for |
| *Validation Information* | ❌ | Not run | The verification: what a server does not offer is no failure ([P25](#p25-query-validations-returns-no-validation-information)) |

Policies, envelopes, certificates and signatures for other libraries, which were in
table 18 and in table 11, are not of KMIP and left this page. They have suites of their
own, run the same day:

| Suite | Pass | What does not |
|---|---:|---|
| `agility` | 19 of 25 | [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given), [P31](#p31-one-application-specific-information-for-each-object), [P32](#p32-ephemeral-is-not-followed), [P14](#p14-get-returns-a-certificate-or-a-split-key-inside-a-symmetric-key-structure), [P36](#p36-register-refuses-the-name-of-a-destroyed-object), and *Certify*, which it was not set up for |
| `data` | 20 of 20 | |
| `client` | 15 of 15 | |
| `signing` | 2 of 13 | The public key of RSA (P37), and P-256, which it does not create by the algorithm EC |
| `transfer` | 3 of 13 | The same two, and a key wrapped with AES or RSA ([P9](#p9-aes-key-wrapping-does-not-follow-no-encoding)) |
| `tools` | 7 of 9 | `kmipkit-probe`, which keeps one connection (P1), and P-256 |
| `oasis` | 77 of 238 | Most of them begin with an operation that the server does not have |

The same verification written in C, Java, C#, C++, Python and Go gives the same
outcome for every check.

## Its profile

None: the server needs no setting of a profile. What it needs, a connection
for each request, is not a setting of a profile but of the connection, which
belongs to the program.

[`kmipkit-probe`](../probe.md) confirmed it, over TTLV on TLS in KMIP 3.0
(run `8402d268`, 2026-12-12): the profile it wrote has no setting, since
every answer it tried was read in the standard form. It measured nothing of
JSON or XML, which the server does not offer. It was given the product by
hand (`--product`, `--product-version`, `--product-vendor`): the server says
its version and its vendor identification (`pqctoday-hsm`) in its answer to
*Query*, but not its name. As the probe keeps one connection and sends
nothing twice, about half of its requests found the connection closed by
the server (P1), its *Destroy* among them; the server keeps everything in
memory, so stopping it removed what the probe left.

## How it was run

[`verifications/pqctoday`](../../verifications/pqctoday/README.md) builds
and starts it: KMIP 3.0 on 127.0.0.1:5696, its own certificate and a client
certificate from a test authority, the default policy (every operation
allowed), no user names or passwords, and not set up as a certificate
authority, so *Certify* and *Re-certify* are refused.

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

Every check is tried **the standard way** first. If it does not pass, it is tried again, from the start, **the flexible way**: `EnumerationNames::Hexadecimal` (enumeration values written as numbers in JSON and XML, the other form the KMIP Profiles define), `MaskNames::Number` (masks written as their numbers instead of the names of their bits, the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read without the attributes that are not as KMIP defines them, which are kept apart). Passing either way counts as compatible, and the outcome says which; a check fails only if both ways fail, and then the outcome shown is that of the flexible way, the furthest the check got, with the standard way's failure as a note ("the standard way: ...") when it was another.

| Suite | Result | Pass | Flexible only | Fail | Not run |
|---|---:|---:|---:|---:|---:|
| `kmip` | 319 of 614 (see the WARNING: a failure may be of the server's settings) | 319 | 0 | 295 | 14 |

### `kmip` in each configuration

What KMIP defines, each thing tried by itself, in each version.

| Configuration | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Transport error | Not in this version | Not run |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 3.0 TTLV/TLS | 319 | 0 | 184 | 9 | 101 | 1 | 11 | 3 |

A check that is the evidence for two tables (for example, *Query Server Information* for the operation *Query* and for the base object *Server Information*) is counted in both, and one of `post-quantum` also in the suite it is of.

### How to read the tables

- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did not; N/A KMIPKit does not send it in that version because the standard does not define it there; · nothing was tried, or it was not run and the list at the end says why. When the transports disagree the cell lists them.
- **Passed**: checks passed / checks run for that version, over every transport; in brackets, how many of them only the flexible way.
- **≠**: the transports disagree. Every ≠, 🔧, ❌ and ⚠️ is explained in the detail list at the end.

## 1. Operations by KMIP version

| Operation | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Activate | ✅ | 1/1 |  |  |
| Add Attribute | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-1-add-attribute)) |
| Adjust Attribute | ❌ | 0/1 |  | Refused by the server ([checks](#check-1-adjust-attribute)) |
| Archive | ✅ | 1/1 |  |  |
| Cancel | ✅ | 1/1 |  |  |
| Certify | ❌ | 0/3 |  | Refused by the server ([checks](#check-1-certify)) |
| Check | ✅ | 1/1 |  |  |
| Create | ✅ | 1/1 |  |  |
| Create Credential | ⚠️ | 2/5 |  | The server: [P19](#p19-create-credential-reads-a-hashed-password-credential-as-a-password-credential) Create Credential reads a Hashed Password Credential as a Password Credential; Neither: [P20](#p20-object-type-of-a-credential-made-from-a-certificate) Object Type of a credential made from a certificate |
| Create Group | ✅ | 1/1 |  |  |
| Create Key Pair | ❌ | 0/1 |  | Refused by the server ([checks](#check-1-create-key-pair)) |
| Create Split Key | ✅ | 5/5 |  |  |
| Create User | ✅ | 1/1 |  |  |
| Deactivate | ✅ | 1/1 |  |  |
| Decapsulate | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-1-decapsulate)) |
| Decrypt | ✅ | 1/1 |  |  |
| Delegated Login | ❌ | 0/1 |  | Refused by the server ([checks](#check-1-delegated-login)) |
| Delete Attribute | ❌ | 0/2 |  | Refused by the server ([checks](#check-1-delete-attribute)) |
| Derive Key | ✅ | 1/1 |  |  |
| Destroy | ✅ | 2/2 |  |  |
| Discover Versions | ✅ | 2/2 |  |  |
| Encapsulate | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-1-encapsulate)) |
| Encrypt | ✅ | 1/1 |  |  |
| Export | ✅ | 2/2 |  |  |
| Get | ✅ | 3/3 |  |  |
| Get Attribute List | ✅ | 1/1 |  |  |
| Get Attributes | ✅ | 3/3 |  |  |
| Get Constraints | ✅ | 1/1 |  |  |
| Get Usage Allocation | ❌ | 0/1 |  | Refused by the server ([checks](#check-1-get-usage-allocation)) |
| Hash | ✅ | 1/1 |  |  |
| Import | ⚠️ | 1/3 |  | The server: [P15](#p15-import-ignores-the-state-and-the-key-wrap-type-it-is-given) Import ignores the State and the Key Wrap Type it is given |
| Interop | ❌ | 0/1 |  | Refused by the server ([checks](#check-1-interop)) |
| Join Split Key | ❌ | 0/4 |  | Refused by the server ([checks](#check-1-join-split-key)) |
| Locate | ⚠️ | 11/31 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given; The server: [P18](#p18-locate-ignores-some-attributes-instead-of-refusing-them) Locate ignores some attributes instead of refusing them |
| Log | ✅ | 1/1 |  |  |
| Login | ✅ | 1/1 |  |  |
| Logout | ❌ | 0/1 |  | The server's design: [P21](#p21-a-ticket-still-works-after-logout) A ticket still works after Logout |
| MAC | ✅ | 1/1 |  |  |
| MAC Verify | ✅ | 1/1 |  |  |
| Modify Attribute | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-1-modify-attribute)) |
| Notify | ❌ | 0/1 |  | Refused by the server ([checks](#check-1-notify)) |
| Obliterate | ✅ | 1/1 |  |  |
| Obtain Lease | ✅ | 1/1 |  |  |
| PKCS#11 | ❌ | 0/1 |  | The server: [P4](#p4-pkcs11-return-code-is-an-integer) PKCS#11 Return Code is an Integer |
| Ping | ✅ | 1/1 |  |  |
| Poll | ✅ | 1/1 |  |  |
| Process | ✅ | 2/2 |  |  |
| Put | ❌ | 0/1 |  | Refused by the server ([checks](#check-1-put)) |
| Query | ⚠️ | 10/13 |  | The server: [P3](#p3-extension-type-is-an-integer) Extension Type is an Integer; The server: [P5](#p5-query-protection-storage-masks-answers-the-masks-outside-their-structure) Query Protection Storage Masks answers the masks outside their structure |
| Query Asynchronous Requests | ⚠️ | 1/2 |  | The server: [P22](#p22-query-asynchronous-requests-leaves-out-finished-requests-not-yet-polled) Query Asynchronous Requests leaves out finished requests not yet polled |
| RNG Retrieve | ✅ | 1/1 |  |  |
| RNG Seed | ✅ | 1/1 |  |  |
| Re-Provision | · | – |  |  |
| Re-certify | ❌ | 0/1 |  | Refused by the server ([checks](#check-1-re-certify)) |
| Re-key | ✅ | 2/2 |  |  |
| Re-key Key Pair | ✅ | 1/1 |  |  |
| Recover | ✅ | 1/1 |  |  |
| Register | ⚠️ | 1/2 |  | The server: [P39](#p39-register-does-not-keep-the-original-creation-date) Register does not keep the Original Creation Date |
| Revoke | ⚠️ | 1/2 |  | Neither: [P38](#p38-revoke-for-another-reason-than-a-compromise) Revoke for another reason than a compromise |
| Set Attribute | ✅ | 1/1 |  |  |
| Set Constraints | ✅ | 1/1 |  |  |
| Set Defaults | ⚠️ | 1/2 |  | The server: [P23](#p23-query-defaults-information-is-always-empty) Query Defaults Information is always empty |
| Set Endpoint Role | ✅ | 1/1 |  |  |
| Sign | ❌ | 0/1 |  | The server: [P37](#p37-a-raw-rsa-public-key-has-a-layout-of-its-own) A raw RSA public key has a layout of its own |
| Signature Verify | ✅ | 1/1 |  |  |
| Validate | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-1-validate)) |

## 2. Messages: batches and the Asynchronous Indicator

| Feature | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Batch: several operations in one message | ✅ | 1/1 |  |  |
| Batch: ID Placeholder | ✅ | 1/1 |  |  |
| Batch Error Continuation Option: Stop (and the default) | ✅ | 2/2 |  |  |
| Batch Error Continuation Option: Continue | ✅ | 1/1 |  |  |
| Batch Error Continuation Option: Undo | ✅ | 1/1 |  |  |
| Asynchronous Indicator: Prohibited | ✅ | 1/1 |  |  |
| Asynchronous Indicator: Optional | ✅ | 1/1 |  |  |
| Asynchronous Indicator: Mandatory | ✅ | 1/1 |  |  |
| Maximum Response Size | ✅ | 1/1 |  |  |
| Client Correlation Value | ✅ | 1/1 |  |  |
| Message Extension | ✅ | 2/2 |  |  |

## 3. Connection: TLS and the network

| Connection | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| TLS 1.2 | ❌ | 0/1 |  | The server: [P2](#p2-only-tls-13) Only TLS 1.3 |
| TLS 1.3 | ✅ | 1/1 |  |  |
| TLS 1.3 with X25519MLKEM768 | ✅ | 1/1 |  |  |
| IPv6 | · | – |  |  |

## 4. Managed objects

| Managed object | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Certificate | ❌ | 0/1 |  | The server: [P14](#p14-get-returns-a-certificate-or-a-split-key-inside-a-symmetric-key-structure) Get returns a Certificate or a Split Key inside a Symmetric Key structure |
| Certificate Request | ❌ | 0/1 |  | Refused by the server ([checks](#check-4-certificate-request)) |
| Symmetric Key | ✅ | 2/2 |  |  |
| Public Key | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-4-public-key)) |
| Private Key | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-4-private-key)) |
| Split Key | ❌ | 0/2 |  | The server: [P14](#p14-get-returns-a-certificate-or-a-split-key-inside-a-symmetric-key-structure) Get returns a Certificate or a Split Key inside a Symmetric Key structure |
| Secret Data | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-4-secret-data)) |
| Opaque Object | ✅ | 1/1 |  |  |
| PGP Key | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-4-pgp-key)) |
| User | ✅ | 1/1 |  |  |
| Group | ✅ | 1/1 |  |  |
| Password Credential | ✅ | 1/1 |  |  |
| Device Credential | ✅ | 1/1 |  |  |
| One Time Password Credential | ❌ | 0/1 |  | Refused by the server ([checks](#check-4-one-time-password-credential)) |
| Hashed Password Credential | ❌ | 0/1 |  | Refused by the server ([checks](#check-4-hashed-password-credential)) |

## 5. Base objects

| Base object | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Attribute | ✅ | 1/1 |  |  |
| Credential | ✅ | 4/4 |  |  |
| Key Block | ✅ | 1/1 |  |  |
| Key Value | ✅ | 1/1 |  |  |
| Key Wrapping Data | ❌ | 0/1 |  | The server: [P9](#p9-aes-key-wrapping-does-not-follow-no-encoding) AES key wrapping does not follow No Encoding |
| Key Wrapping Specification | ❌ | 0/1 |  | The server: [P9](#p9-aes-key-wrapping-does-not-follow-no-encoding) AES key wrapping does not follow No Encoding |
| Server Information | ✅ | 1/1 |  |  |
| Extension Information | ❌ | 0/2 |  | The server: [P3](#p3-extension-type-is-an-integer) Extension Type is an Integer |
| Data | ✅ | 1/1 |  |  |
| Data Length | ✅ | 1/1 |  |  |
| Signature Data | ❌ | 0/1 |  | The server: [P37](#p37-a-raw-rsa-public-key-has-a-layout-of-its-own) A raw RSA public key has a layout of its own |
| MAC Data | ✅ | 1/1 |  |  |
| Nonce | ✅ | 1/1 |  |  |
| Correlation Value | ❌ | 0/3 |  | The server: [P17](#p17-multi-part-operations-do-not-return-a-correlation-value) Multi-part operations do not return a Correlation Value |
| Init Indicator | ❌ | 0/3 |  | The server: [P17](#p17-multi-part-operations-do-not-return-a-correlation-value) Multi-part operations do not return a Correlation Value |
| Final Indicator | ❌ | 0/3 |  | The server: [P17](#p17-multi-part-operations-do-not-return-a-correlation-value) Multi-part operations do not return a Correlation Value |
| RNG Parameters | ✅ | 1/1 |  |  |
| Profile Information | ✅ | 1/1 |  |  |
| Validation Information | · | – |  | Neither: [P25](#p25-query-validations-returns-no-validation-information) Query Validations returns no Validation Information |
| Capability Information | ✅ | 1/1 |  |  |
| Authenticated Encryption Additional Data | ✅ | 1/1 |  |  |
| Authenticated Encryption Tag | ✅ | 1/1 |  |  |

## 6. Transparent key structures

| Structure | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Symmetric Key | ✅ | 2/2 |  |  |
| DSA Private Key | ✅ | 1/1 |  |  |
| DSA Public Key | ✅ | 1/1 |  |  |
| RSA Private Key | ❌ | 0/2 |  | Refused by the server ([checks](#check-6-rsa-private-key)) |
| RSA Public Key | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-6-rsa-public-key)) |
| DH Private Key | ❌ | 0/1 |  | Refused by the server ([checks](#check-6-dh-private-key)) |
| DH Public Key | ❌ | 0/1 |  | Refused by the server ([checks](#check-6-dh-public-key)) |
| EC Private Key | ❌ | 0/2 |  | Refused by the server ([checks](#check-6-ec-private-key)) |
| EC Public Key | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-6-ec-public-key)) |

## 7. Key format types

| Object: Key Format Type | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Symmetric Key: Raw | ✅ | 2/2 |  |  |
| Symmetric Key: Transparent Symmetric Key | ✅ | 2/2 |  |  |
| Symmetric Key: Opaque | ❌ | 0/1 |  | Refused by the server ([checks](#check-7-symmetric-key-opaque)) |
| Secret Data: Raw | ✅ | 1/1 |  |  |
| Secret Data: Opaque | ✅ | 1/1 |  |  |
| RSA Private Key: PKCS#1 | ⚠️ | 2/3 |  | The server: [P26](#p26-the-default-format-of-get-is-the-format-of-register) The default format of Get is the format of Register |
| RSA Private Key: PKCS#8 | ✅ | 2/2 |  |  |
| RSA Private Key: Transparent RSA Private Key | ❌ | 0/2 |  | Refused by the server ([checks](#check-7-rsa-private-key-transparent-rsa-private-key)) |
| RSA Public Key: PKCS#1 | ⚠️ | 1/3 |  | The server: [P26](#p26-the-default-format-of-get-is-the-format-of-register) The default format of Get is the format of Register; Neither: [P27](#p27-the-server-converts-few-key-formats) The server converts few key formats |
| RSA Public Key: PKCS#8 | ✅ | 1/1 |  |  |
| RSA Public Key: Transparent RSA Public Key | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-7-rsa-public-key-transparent-rsa-public-key)) |
| RSA Public Key: X.509 | ✅ | 2/2 |  |  |
| EC Private Key: Transparent EC Private Key | ❌ | 0/3 |  | The server: [P26](#p26-the-default-format-of-get-is-the-format-of-register) The default format of Get is the format of Register; Neither: [P27](#p27-the-server-converts-few-key-formats) The server converts few key formats |
| EC Private Key: PKCS#8 | ✅ | 2/2 |  |  |
| EC Private Key: ECPrivateKey | ❌ | 0/2 |  | Refused by the server ([checks](#check-7-ec-private-key-ecprivatekey)) |
| EC Public Key: Transparent EC Public Key | ⚠️ | 1/3 |  | The server: [P26](#p26-the-default-format-of-get-is-the-format-of-register) The default format of Get is the format of Register; Neither: [P27](#p27-the-server-converts-few-key-formats) The server converts few key formats |
| EC Public Key: PKCS#8 | ✅ | 1/1 |  |  |
| EC Public Key: X.509 | ✅ | 2/2 |  |  |
| DSA Private Key: Transparent DSA Private Key | ✅ | 1/1 |  |  |
| DSA Public Key: Transparent DSA Public Key | ✅ | 1/1 |  |  |
| Certificate: X.509 | ❌ | 0/2 |  | The server: [P14](#p14-get-returns-a-certificate-or-a-split-key-inside-a-symmetric-key-structure) Get returns a Certificate or a Split Key inside a Symmetric Key structure |
| Certificate Request: PKCS#10 | ❌ | 0/1 |  | Refused by the server ([checks](#check-7-certificate-request-pkcs10)) |
| Private Key: PKCS#12 | ❌ | 0/1 |  | Refused by the server ([checks](#check-7-private-key-pkcs12)) |
| ML-KEM Private Key: Seed Private Key | ❌ | 0/2 |  | Refused by the server ([checks](#check-7-ml-kem-private-key-seed-private-key)) |
| ML-KEM Private Key: PKCS#8 | ❌ | 0/2 |  | Refused by the server ([checks](#check-7-ml-kem-private-key-pkcs8)) |
| ML-KEM Public Key: X.509 | ❌ | 0/2 |  | Refused by the server ([checks](#check-7-ml-kem-public-key-x509)) |
| ML-DSA Private Key: Seed Private Key | ❌ | 0/2 |  | Refused by the server ([checks](#check-7-ml-dsa-private-key-seed-private-key)) |
| ML-DSA Private Key: PKCS#8 | ❌ | 0/2 |  | Refused by the server ([checks](#check-7-ml-dsa-private-key-pkcs8)) |
| ML-DSA Public Key: X.509 | ❌ | 0/2 |  | Refused by the server ([checks](#check-7-ml-dsa-public-key-x509)) |
| Key Compression Type: EC Public Key Type Uncompressed | ❌ | 0/1 |  | Refused by the server ([checks](#check-7-key-compression-type-ec-public-key-type-uncompressed)) |
| Key Compression Type: EC Public Key Type X9.62 Compressed Prime | ❌ | 0/1 |  | Refused by the server ([checks](#check-7-key-compression-type-ec-public-key-type-x962-compressed-prime)) |

## 8. Algorithms: symmetric key generation (Create)

| Key | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| AES-128 | ✅ | 1/1 |  |  |
| AES-192 | ✅ | 1/1 |  |  |
| AES-256 | ✅ | 1/1 |  |  |
| AES-512 (for XTS) | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-aes-512-for-xts)) |
| ChaCha20-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-chacha20-256)) |
| ChaCha20-Poly1305-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-chacha20-poly1305-256)) |
| HMAC-SHA1 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-hmac-sha1)) |
| HMAC-SHA224 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-hmac-sha224)) |
| HMAC-SHA256 | ✅ | 1/1 |  |  |
| HMAC-SHA384 | ✅ | 1/1 |  |  |
| HMAC-SHA512 | ✅ | 1/1 |  |  |
| HMAC-SHA3-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-hmac-sha3-256)) |
| HMAC-SHA3-512 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-hmac-sha3-512)) |
| 3DES-168 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-3des-168)) |
| Camellia-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-camellia-256)) |
| ARIA-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-aria-256)) |
| SM4-128 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-sm4-128)) |
| Twofish-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-twofish-256)) |
| Secret Data (Create) | ❌ | 0/1 |  | Refused by the server ([checks](#check-8-secret-data-create)) |

## 9. Algorithms: key pairs (Create Key Pair)

| Key pair | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| RSA-1024 | ❌ | 0/1 |  | Refused by the server ([checks](#check-9-rsa-1024)) |
| RSA-2048 | ❌ | 0/1 |  | The server: [P37](#p37-a-raw-rsa-public-key-has-a-layout-of-its-own) A raw RSA public key has a layout of its own |
| RSA-3072 | ❌ | 0/1 |  | The server: [P37](#p37-a-raw-rsa-public-key-has-a-layout-of-its-own) A raw RSA public key has a layout of its own |
| RSA-4096 | ❌ | 0/1 |  | The server: [P37](#p37-a-raw-rsa-public-key-has-a-layout-of-its-own) A raw RSA public key has a layout of its own |
| EC P-192 | ❌ | 0/1 |  | Refused by the server ([checks](#check-9-ec-p-192)) |
| EC P-224 | ❌ | 0/1 |  | Refused by the server ([checks](#check-9-ec-p-224)) |
| EC P-256 | ❌ | 0/4 |  | Refused by the server ([checks](#check-9-ec-p-256)) |
| EC P-384 | ❌ | 0/1 |  | Refused by the server ([checks](#check-9-ec-p-384)) |
| EC P-521 | ❌ | 0/1 |  | Refused by the server ([checks](#check-9-ec-p-521)) |
| EC secp256k1 | ❌ | 0/1 |  | Refused by the server ([checks](#check-9-ec-secp256k1)) |
| EC brainpoolP256r1 | ❌ | 0/1 |  | Refused by the server ([checks](#check-9-ec-brainpoolp256r1)) |
| X25519 | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-9-x25519)) |
| X448 | ✅ | 1/1 |  |  |
| Ed25519 | ✅ | 2/2 |  |  |
| Ed448 | ✅ | 1/1 |  |  |
| DSA-2048 | ❌ | 0/1 |  | Refused by the server ([checks](#check-9-dsa-2048)) |
| DH-2048 | ❌ | 0/1 |  | Refused by the server ([checks](#check-9-dh-2048)) |
| ML-KEM-512 | ✅ | 2/2 |  |  |
| ML-KEM-768 | ✅ | 2/2 |  |  |
| ML-KEM-1024 | ✅ | 2/2 |  |  |
| ML-DSA-44 | ✅ | 2/2 |  |  |
| ML-DSA-65 | ✅ | 2/2 |  |  |
| ML-DSA-87 | ✅ | 2/2 |  |  |
| SLH-DSA-SHA2-128s | ✅ | 2/2 |  |  |

## 10. Algorithms and modes: Encrypt and Decrypt

| Algorithm | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| AES-GCM | ✅ | 4/4 |  |  |
| AES-CBC (PKCS#5 padding) | ⚠️ | 2/3 |  | Neither: [P28](#p28-aes-cbc-without-a-padding-method) AES-CBC without a Padding Method |
| AES-CBC (no padding) | ✅ | 1/1 |  |  |
| AES-ECB | ✅ | 2/2 |  |  |
| AES-CTR | ✅ | 1/1 |  |  |
| AES-CFB | ❌ | 0/1 |  | Refused by the server ([checks](#check-10-aes-cfb)) |
| AES-OFB | ✅ | 1/1 |  |  |
| AES-CCM | ✅ | 1/1 |  |  |
| AES-XTS | ❌ | 0/2 |  | Refused by the server ([checks](#check-10-aes-xts)) |
| AES Key Wrap (RFC 3394) as a mode of Encrypt | ❌ | 0/1 |  | Refused by the server ([checks](#check-10-aes-key-wrap-rfc-3394-as-a-mode-of-encrypt)) |
| AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt | ❌ | 0/1 |  | Refused by the server ([checks](#check-10-aes-key-wrap-with-padding-rfc-5649-as-a-mode-of-encrypt)) |
| ChaCha20-Poly1305 | ⚠️ | 1/2 |  | Neither: [P29](#p29-a-chacha20-key-used-for-chacha20-poly1305) A ChaCha20 key used for ChaCha20-Poly1305 |
| ChaCha20 | ✅ | 2/2 |  |  |
| 3DES-CBC | ❌ | 0/1 |  | Refused by the server ([checks](#check-10-3des-cbc)) |
| RSA-OAEP | ⚠️ | 4/5 |  | Refused by the server ([checks](#check-10-rsa-oaep)) |
| RSA PKCS#1 v1.5 | ❌ | 0/1 |  | Refused by the server ([checks](#check-10-rsa-pkcs1-v15)) |

## 11. Algorithms: Sign and Signature Verify

| Algorithm | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| RSASSA-PSS, SHA-256 | ⚠️ | 2/3 |  | The server: [P8](#p8-rsa-sign-ignores-the-digital-signature-algorithm) RSA Sign ignores the Digital Signature Algorithm |
| RSASSA-PSS, SHA-384 | ✅ | 1/1 |  |  |
| RSASSA-PSS, SHA-512 | ✅ | 1/1 |  |  |
| RSA PKCS#1 v1.5, SHA-1 | ❌ | 0/1 |  | Refused by the server ([checks](#check-11-rsa-pkcs1-v15-sha-1)) |
| RSA PKCS#1 v1.5, SHA-256 | ✅ | 2/2 |  |  |
| RSA PKCS#1 v1.5, SHA-384 | ⚠️ | 1/2 |  | The server: [P8](#p8-rsa-sign-ignores-the-digital-signature-algorithm) RSA Sign ignores the Digital Signature Algorithm |
| RSA PKCS#1 v1.5, SHA-512 | ⚠️ | 1/2 |  | The server: [P8](#p8-rsa-sign-ignores-the-digital-signature-algorithm) RSA Sign ignores the Digital Signature Algorithm |
| ECDSA P-256, SHA-256 | ❌ | 0/3 |  | Refused by the server ([checks](#check-11-ecdsa-p-256-sha-256)) |
| ECDSA P-384, SHA-384 | ❌ | 0/2 |  | Refused by the server ([checks](#check-11-ecdsa-p-384-sha-384)) |
| ECDSA P-521, SHA-512 | ❌ | 0/2 |  | Refused by the server ([checks](#check-11-ecdsa-p-521-sha-512)) |
| ECDSA secp256k1, SHA-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-11-ecdsa-secp256k1-sha-256)) |
| Ed25519 | ✅ | 1/1 |  |  |
| Ed448 | ✅ | 1/1 |  |  |
| Digested Data (RSASSA-PSS, SHA-256) | ❌ | 0/1 |  | The server: [P8](#p8-rsa-sign-ignores-the-digital-signature-algorithm) RSA Sign ignores the Digital Signature Algorithm |
| Digested Data (RSA PKCS#1 v1.5, SHA-256) | ❌ | 0/1 |  | The server: [P40](#p40-digested-data-is-not-read) Digested Data is not read |
| Digested Data (ECDSA P-256, SHA-256) | ❌ | 0/1 |  | Refused by the server ([checks](#check-11-digested-data-ecdsa-p-256-sha-256)) |
| ML-DSA-65 | ✅ | 3/3 |  |  |
| SLH-DSA-SHA2-128s | ✅ | 2/2 |  |  |

## 12. Algorithms: MAC and MAC Verify

| Algorithm | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| HMAC-MD5 | ❌ | 0/3 |  | Refused by the server ([checks](#check-12-hmac-md5)) |
| HMAC-SHA1 | ❌ | 0/3 |  | Refused by the server ([checks](#check-12-hmac-sha1)) |
| HMAC-SHA224 | ❌ | 0/3 |  | Refused by the server ([checks](#check-12-hmac-sha224)) |
| HMAC-SHA256 | ✅ | 3/3 |  |  |
| HMAC-SHA384 | ✅ | 3/3 |  |  |
| HMAC-SHA512 | ✅ | 3/3 |  |  |
| HMAC-SHA3-224 | ❌ | 0/3 |  | Refused by the server ([checks](#check-12-hmac-sha3-224)) |
| HMAC-SHA3-256 | ✅ | 3/3 |  |  |
| HMAC-SHA3-384 | ❌ | 0/3 |  | Refused by the server ([checks](#check-12-hmac-sha3-384)) |
| HMAC-SHA3-512 | ✅ | 3/3 |  |  |
| AES-CMAC | ❌ | 0/3 |  | Refused by the server ([checks](#check-12-aes-cmac)) |

## 13. Algorithms: Hash

| Algorithm | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| MD5 | ❌ | 0/1 |  | Refused by the server ([checks](#check-13-md5)) |
| SHA-1 | ❌ | 0/1 |  | Refused by the server ([checks](#check-13-sha-1)) |
| SHA-224 | ❌ | 0/1 |  | Refused by the server ([checks](#check-13-sha-224)) |
| SHA-256 | ✅ | 1/1 |  |  |
| SHA-384 | ✅ | 1/1 |  |  |
| SHA-512 | ✅ | 1/1 |  |  |
| SHA-512/224 | ✅ | 1/1 |  |  |
| SHA-512/256 | ✅ | 1/1 |  |  |
| SHA3-224 | ✅ | 1/1 |  |  |
| SHA3-256 | ✅ | 1/1 |  |  |
| SHA3-384 | ✅ | 1/1 |  |  |
| SHA3-512 | ✅ | 1/1 |  |  |
| RIPEMD-160 | ❌ | 0/1 |  | Refused by the server ([checks](#check-13-ripemd-160)) |

## 14. Algorithms: Derive Key

| Method | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| PBKDF2, SHA-1 | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-pbkdf2-sha-1)) |
| PBKDF2, SHA-256 | ✅ | 1/1 |  |  |
| PBKDF2, SHA-512 | ✅ | 1/1 |  |  |
| HKDF, SHA-256 | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-hkdf-sha-256)) |
| HKDF, SHA-512 | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-hkdf-sha-512)) |
| HASH, SHA-256 | ✅ | 1/1 |  |  |
| HMAC, SHA-256 | ✅ | 1/1 |  |  |
| ENCRYPT | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-encrypt)) |
| NIST 800-108-C | ✅ | 1/1 |  |  |
| NIST 800-108-F | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-nist-800-108-f)) |
| NIST 800-108-DPI | ✅ | 1/1 |  |  |
| Asymmetric Key | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-asymmetric-key)) |
| AWS Signature Version 4 | ❌ | 0/1 |  | Refused by the server ([checks](#check-14-aws-signature-version-4)) |

## 15. Algorithms: key wrapping (Get, Export, Register, Import)

| Scheme | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| AES Key Wrap (RFC 3394) | ❌ | 0/4 |  | The server: [P9](#p9-aes-key-wrapping-does-not-follow-no-encoding) AES key wrapping does not follow No Encoding |
| AES Key Wrap with Padding (RFC 5649) | ❌ | 0/4 |  | The server: [P9](#p9-aes-key-wrapping-does-not-follow-no-encoding) AES key wrapping does not follow No Encoding |
| AES-GCM | ❌ | 0/4 |  | The server: [P15](#p15-import-ignores-the-state-and-the-key-wrap-type-it-is-given) Import ignores the State and the Key Wrap Type it is given |
| RSA-OAEP | ❌ | 0/3 |  | Refused by the server ([checks](#check-15-rsa-oaep)) |
| RSA PKCS#1 v1.5 | ❌ | 0/1 |  | Refused by the server ([checks](#check-15-rsa-pkcs1-v15)) |
| Wrapped for a cloud (RSA-OAEP, then RFC 5649) | ❌ | 0/1 |  | Refused by the server ([checks](#check-15-wrapped-for-a-cloud-rsa-oaep-then-rfc-5649)) |
| Encoding Option: TTLV Encoding | ✅ | 2/2 |  |  |
| Wrapping Method: MAC/sign | ❌ | 0/1 |  | Refused by the server ([checks](#check-15-wrapping-method-macsign)) |

## 16. Attributes

| Attribute | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Activation Date | ✅ | 4/4 |  |  |
| Alternative Name | ✅ | 2/2 |  |  |
| Always Sensitive | ⚠️ | 1/2 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| Application Specific Information | ✅ | 2/2 |  |  |
| Archive Date | ❌ | 0/1 |  | The server: [P11](#p11-get-attributes-cannot-be-asked-for-some-attributes) Get Attributes cannot be asked for some attributes; The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Certificate Attributes | ⚠️ | 2/3 |  | Refused by the server ([checks](#check-16-certificate-attributes)) |
| Certificate Length | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-16-certificate-length)) |
| Certificate Type | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-16-certificate-type)) |
| Certify Counter | ❌ | 0/1 |  | The server: [P11](#p11-get-attributes-cannot-be-asked-for-some-attributes) Get Attributes cannot be asked for some attributes; The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Comment | ⚠️ | 1/2 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| Compromise Date | ✅ | 1/1 |  |  |
| Compromise Occurrence Date | ❌ | 0/1 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Contact Information | ⚠️ | 1/2 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| Credential Link | ❌ | 0/1 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Cryptographic Algorithm | ✅ | 1/1 |  |  |
| Cryptographic Domain Parameters | ❌ | 0/1 |  | Refused by the server ([checks](#check-16-cryptographic-domain-parameters)) |
| Cryptographic Length | ✅ | 1/1 |  |  |
| Cryptographic Parameters | ❌ | 0/2 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Cryptographic Usage Mask | ✅ | 1/1 |  |  |
| Deactivation Date | ⚠️ | 2/3 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Deactivation Reason | ❌ | 0/1 |  | The server: [P11](#p11-get-attributes-cannot-be-asked-for-some-attributes) Get Attributes cannot be asked for some attributes |
| Decrypt Counter | ❌ | 0/1 |  | The server: [P11](#p11-get-attributes-cannot-be-asked-for-some-attributes) Get Attributes cannot be asked for some attributes; The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Description | ⚠️ | 1/2 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| Destroy Date | ✅ | 1/1 |  |  |
| Digest | ✅ | 1/1 |  |  |
| Digest: of the Key Material | ⚠️ | 1/5 |  | Refused by the server ([checks](#check-16-digest-of-the-key-material)) |
| Digital Signature Algorithm | ❌ | 0/2 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Encrypt Counter | ❌ | 0/1 |  | The server: [P11](#p11-get-attributes-cannot-be-asked-for-some-attributes) Get Attributes cannot be asked for some attributes; The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Extractable | ⚠️ | 1/3 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| Fresh | ✅ | 2/2 |  |  |
| Group Link | ✅ | 1/1 |  |  |
| Initial Date | ✅ | 1/1 |  |  |
| Key Format Type | ✅ | 1/1 |  |  |
| Key Value Location | ❌ | 0/1 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Key Value Present | ❌ | 0/1 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Last Change Date | ✅ | 1/1 |  |  |
| Lease Time | ✅ | 1/1 |  |  |
| Link | N/A | – |  | Neither: [P30](#p30-link-not-in-kmip-30-and-the-rest-refused) Link: not in KMIP 3.0, and the rest refused |
| Name | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-16-name)) |
| Never Extractable | ⚠️ | 1/2 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| NIST Key Type | ❌ | 0/1 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given; The server: [P11](#p11-get-attributes-cannot-be-asked-for-some-attributes) Get Attributes cannot be asked for some attributes |
| NIST Security Category | ❌ | 0/1 |  | The server: [P11](#p11-get-attributes-cannot-be-asked-for-some-attributes) Get Attributes cannot be asked for some attributes; The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Object Class | ✅ | 1/1 |  |  |
| Object Group | N/A | – |  |  |
| Object Type | ✅ | 1/1 |  |  |
| Opaque Data Type | ❌ | 0/1 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Original Creation Date | ✅ | 1/1 |  |  |
| PKCS#12 Friendly Name | ❌ | 0/2 |  | The server: [P11](#p11-get-attributes-cannot-be-asked-for-some-attributes) Get Attributes cannot be asked for some attributes |
| Process Start Date | ⚠️ | 1/2 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| Protect Stop Date | ⚠️ | 1/2 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| Protection Level | ❌ | 0/2 |  | The server: [P7](#p7-add-attribute-does-not-read-protection-level-or-protection-period) Add Attribute does not read Protection Level or Protection Period; The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| Protection Period | ❌ | 0/2 |  | The server: [P7](#p7-add-attribute-does-not-read-protection-level-or-protection-period) Add Attribute does not read Protection Level or Protection Period; The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| Protection Storage Mask | ❌ | 0/1 |  | The server: [P11](#p11-get-attributes-cannot-be-asked-for-some-attributes) Get Attributes cannot be asked for some attributes |
| Quantum Safe | ⚠️ | 1/2 |  | Refused by the server ([checks](#check-16-quantum-safe)) |
| Random Number Generator | ✅ | 1/1 |  |  |
| Revocation Reason | ❌ | 0/1 |  | The server: [P11](#p11-get-attributes-cannot-be-asked-for-some-attributes) Get Attributes cannot be asked for some attributes |
| Rotate Automatic | ✅ | 1/1 |  |  |
| Rotate Date | ❌ | 0/1 |  | Neither: [P13](#p13-which-key-carries-the-rotate-date-after-re-key) Which key carries the Rotate Date after Re-key |
| Rotate Generation | ❌ | 0/1 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Rotate Interval | ✅ | 2/2 |  |  |
| Rotate Latest | ❌ | 0/2 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Rotate Name | ✅ | 3/3 |  |  |
| Rotate Offset | ❌ | 0/2 |  | The server: [P6](#p6-rotate-offset-is-read-as-an-integer) Rotate Offset is read as an Integer |
| Sensitive | ⚠️ | 2/4 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| Short Unique Identifier | ✅ | 2/2 |  |  |
| Sign Counter | ❌ | 0/1 |  | The server: [P11](#p11-get-attributes-cannot-be-asked-for-some-attributes) Get Attributes cannot be asked for some attributes; The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Signature Verify Counter | ❌ | 0/1 |  | The server: [P11](#p11-get-attributes-cannot-be-asked-for-some-attributes) Get Attributes cannot be asked for some attributes; The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| State | ✅ | 2/2 |  |  |
| Unique Identifier | ✅ | 1/1 |  |  |
| Usage Limits | ❌ | 0/2 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| Vendor Attribute | ✅ | 3/3 |  |  |
| X.509 Certificate Identifier | ❌ | 0/2 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| X.509 Certificate Issuer | ❌ | 0/2 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| X.509 Certificate Subject | ❌ | 0/2 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |

## 17. What each KMIP version defines

| Rule | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Query Operations: only operations of the version | ✅ | 1/1 |  |  |
| Query Objects: only object types of the version | ✅ | 1/1 |  |  |
| Get Attributes: every attribute as the version defines it | ✅ | 1/1 |  |  |
| Links: Link (2.0, 2.1), an attribute for each type (3.0) | ✅ | 1/1 |  |  |
| Groups: Object Group (2.0, 2.1), Group Link (3.0) | ✅ | 1/1 |  |  |
| Unique Identifier: a Name Reference (3.0) | ❌ | 0/1 |  | Refused by the server ([checks](#check-17-unique-identifier-a-name-reference-30)) |

## 18. Changing keys and algorithms: what the server does by itself

| Behaviour | Measured 3.0 | Passed 3.0 |  | Comment |
| --- | :---: | :---: | :---: | --- |
| Re-key: the Name moves to the new key | ✅ | 1/1 |  |  |
| Re-key: the old key still decrypts | ✅ | 1/1 |  |  |
| Re-key: a new Cryptographic Length | ✅ | 1/1 |  |  |
| Locate by Name and State: the key in use after Re-key | ✅ | 1/1 |  |  |
| Locate by Rotate Name and Rotate Latest | ❌ | 0/1 |  | The server: [P12](#p12-attributes-the-server-should-set-and-does-not) Attributes the server should set and does not |
| Batch: Decrypt with Ephemeral, then Encrypt of its output | ❌ | 0/1 |  | The server: [P32](#p32-ephemeral-is-not-followed) Ephemeral is not followed |
| Replacement links written by the client | ✅ | 1/1 |  |  |
| Rotate Automatic: a short interval rotates the key | ❌ | 0/1 |  | The server: [P33](#p33-rotate-automatic-does-not-rotate-a-key) Rotate Automatic does not rotate a key |
| Quantum Safe: AES-128 for 13 years is refused (QS-M-2) | ✅ | 1/1 |  |  |
| Opaque Object: Last Change Date follows a change | ❌ | 0/1 |  | Refused by the server ([checks](#check-18-opaque-object-last-change-date-follows-a-change)) |
| Protect Stop Date: past it, Encrypt is refused | ❌ | 0/1 |  | The server: [P10](#p10-create-keeps-only-some-of-the-attributes-it-is-given) Create keeps only some of the attributes it is given |
| Set Constraints: a Create outside them is refused | ❌ | 0/1 |  | The server: [P34](#p34-constraints-are-accepted-and-not-enforced) Constraints are accepted and not enforced |
| Application Specific Information: two instances in one Create | ❌ | 0/1 |  | The server: [P31](#p31-one-application-specific-information-for-each-object) One Application Specific Information for each object |
| Application Specific Information: 1024 characters of Application Data | ✅ | 1/1 |  |  |
| Application Specific Information: in the common attributes of Create Key Pair | ❌ | 0/1 |  | The server: [P31](#p31-one-application-specific-information-for-each-object) One Application Specific Information for each object |
| Application Specific Information: kept by Register | ✅ | 1/1 |  |  |
| Application Specific Information: Re-key gives it to the new key | ✅ | 1/1 |  |  |

<!-- End of the tables of the report. -->

## The differences

Analysis of the results above, which `kmipkit-verify`
(`verifications/rust`) generates.

- Server: `pqctoday-kmip` 0.17.0, built from the commit `e8ee385` of
  [`pqctoday-org/pqctoday-hsm`](https://github.com/pqctoday-org/pqctoday-hsm/tree/main/kmip),
  as [`verifications/pqctoday`](../../verifications/pqctoday/README.md)
  says: KMIP 3.0 only, TTLV over TLS 1.3, client certificates, its default
  policy, everything in memory. It answers *Query* with its version and the
  vendor identification `pqctoday-hsm`, and no server name, which is why the
  report is titled "KMIP server".
- Client: KMIPKit 0.3.0 and what is unreleased after it, KMIP 3.0, with
  `--connection per-request` (P1), run on 2026-12-12 and 2026-12-17, and
  again on 2026-12-22 and, with KMIPKit 1.5.0, on 2026-12-27, which is what the
  tables show.
- Claims: none. The server's README lists its algorithms, not operations or
  attributes in the form of the report.
- Standard: the OASIS *KMIP Specification* 3.0, Committee Specification
  Draft 02, in `KMIP-Docs/`: the version the server implements too.

"Verified" means a check of the suite showed it; "the server's code" means
its sources at that commit say so.

### P1. The server closes the connection after each answer

*Whose:* the server's design.

The server reads one message on a connection, answers it and closes the connection. KMIP does not say a server must keep it open, so it is not a fault; but a client that sends a second message on it gets nothing. Whose, in detail: The server's design (`server/listener.rs` reads one frame). Verified; the server's code.

### P2. Only TLS 1.3

*Whose:* the server. *Rows:* 3 TLS 1.2.

It speaks only TLS 1.3. The KMIP 3.0 *Profiles* (3.1.1, the Basic Authentication Suite) say a server SHOULD support TLS 1.2. Whose, in detail: The server: a SHOULD, not a SHALL. Verified (*TLS 1.2* check).

### P3. Extension Type is an Integer

*Whose:* the server. *Rows:* 1 Query; 5 Extension Information.

*Query Extension List* and *Query Extension Map* answer *Extension Type* as an Integer. The 3.0 specification defines it as an Enumeration. Whose, in detail: The server. Verified: the library refuses to read the answer.

### P4. PKCS#11 Return Code is an Integer

*Whose:* the server. *Rows:* 1 PKCS#11.

*PKCS#11* answers *PKCS#11 Return Code* as an Integer; the specification defines an Enumeration. Whose, in detail: The server. Verified.

### P5. Query Protection Storage Masks answers the masks outside their structure

*Whose:* the server. *Rows:* 1 Query.

*Query Protection Storage Masks* answers the masks directly in the payload, not inside the *Protection Storage Masks* structure the response payload defines. Whose, in detail: The server. Verified.

### P6. Rotate Offset is read as an Integer

*Whose:* the server. *Rows:* 16 Rotate Offset.

*Rotate Offset* is refused as "expected Integer"; the specification defines it as an Interval. Whose, in detail: The server. Verified, in *Create* and *Add Attribute*.

### P7. Add Attribute does not read Protection Level or Protection Period

*Whose:* the server. *Rows:* 16 Protection Level; 16 Protection Period.

*Add Attribute* with *Protection Level* or *Protection Period* is refused with "missing required field: New Attribute", although the request has it: the server does not read those attributes. Whose, in detail: The server. Verified; the request is in the trace.

### P8. RSA Sign ignores the Digital Signature Algorithm

*Whose:* the server. *Rows:* 11 RSASSA-PSS, SHA-256; 11 RSA PKCS#1 v1.5, SHA-384; 11 RSA PKCS#1 v1.5, SHA-512; 11 Digested Data (RSASSA-PSS, SHA-256).

*Sign* with RSA does not look at the *Digital Signature Algorithm*: with RSASSA-PSS, or with SHA-384 or SHA-512, it returns a PKCS#1 v1.5 signature with SHA-256, which OpenSSL does not accept for those parameters. Say the scheme with *Padding Method* and *Hashing Algorithm*: so PSS and PKCS#1 v1.5 work with SHA-256, SHA-384 and SHA-512. *Digested Data* with PSS fails also when it is said so. Whose, in detail: The server. Verified, with OpenSSL.

### P9. AES key wrapping does not follow No Encoding

*Whose:* the server. *Rows:* 5 Key Wrapping Data; 5 Key Wrapping Specification; 15 AES Key Wrap (RFC 3394); 15 AES Key Wrap with Padding (RFC 5649).

AES key wrapping (RFC 3394 and 5649): *Get* and *Export* asked for *No Encoding* wrap the *Key Value* in TTLV all the same. The *Key Wrapping Data* says so (with no *Encoding Option* it is TTLV), and what OpenSSL unwraps, 48 bytes for a key of 32, is the TTLV with the key inside: decode it ([the check](#check-15-encoding-option-ttlv-encoding)). A key registered or imported wrapped comes back unwrapped. Whose, in detail: The server. Verified, with OpenSSL.

### P10. Create keeps only some of the attributes it is given

*Whose:* the server. *Rows:* 1 Locate; 16 Always Sensitive; 16 Comment; 16 Contact Information; 16 Description; 16 Extractable; 16 Never Extractable; 16 NIST Key Type; 16 Process Start Date; 16 Protect Stop Date; 16 Protection Level; 16 Protection Period; 16 Sensitive; 16 Usage Limits; 18 Protect Stop Date: past it, Encrypt is refused.

The checks send Create (AES-256) with one attribute and read it back with Get Attributes; the attribute is missing, or has the server's default (Sensitive false, Extractable true). In the server's code, `ops/create.rs` builds the stored record from `extract_attrs`, which reads only some attributes, and of those it drops Process Start Date, Protect Stop Date, Usage Limits, Sensitive and Extractable; Comment, Description, Contact Information, NIST Key Type and the Protection ones are never read (Add Attribute does keep Comment, Description and Contact Information, which is why those rows are only partly failed). KMIP 3.0 6.1.8 says the request carries "the attributes to be assigned to the object", and the rules of these attributes in section 4 say they may be set by the client. Since Sensitive and Extractable are lost, Get also returns the key in the clear, against 4.61 and 4.26, and Always Sensitive and Never Extractable (4.3, 4.37) come out false. Locate by Process Start Date or Protect Stop Date finds nothing for the same reason, and a key encrypts past the Protect Stop Date asked for (the server's Encrypt does look at that date, when the key has one).

### P11. Get Attributes cannot be asked for some attributes

*Whose:* the server. *Rows:* 16 Archive Date; 16 Certify Counter; 16 Decrypt Counter; 16 Encrypt Counter; 16 Sign Counter; 16 Signature Verify Counter; 16 NIST Security Category; 16 NIST Key Type; 16 PKCS#12 Friendly Name; 16 Protection Storage Mask; 16 Revocation Reason; 16 Deactivation Reason.

Get Attributes with an Attribute Reference returns nothing for these attributes, even when the server has them. In the server's code, `tag_name_from_code` in `kmip30/wire.rs` turns the referenced tag into a name, and it has no entry for Archive Date, the five counters, NIST Security Category, PKCS#12 Friendly Name or Protection Storage Mask; for Revocation Reason and Deactivation Reason it knows only the tags of the inner Code, not the attribute tags (0x420081, 0x4201B8). For NIST Key Type the name "NIST Key Type" does not match "NistKeyType" in `matches_name` of `ops/get_attributes.rs`. Everything unknown becomes "Unknown" and filters out every attribute. KMIP 3.0 6.1.26 says Get Attributes returns the attributes referenced.

### P12. Attributes the server should set and does not

*Whose:* the server. *Rows:* 16 Archive Date; 16 Certify Counter; 16 Decrypt Counter; 16 Encrypt Counter; 16 Sign Counter; 16 Signature Verify Counter; 16 NIST Security Category; 16 Rotate Generation; 16 Rotate Latest; 16 Deactivation Date; 16 Compromise Occurrence Date; 16 Key Value Present; 16 Key Value Location; 16 Digital Signature Algorithm; 16 X.509 Certificate Identifier; 16 X.509 Certificate Issuer; 16 X.509 Certificate Subject; 16 Opaque Data Type; 16 Credential Link; 16 Cryptographic Parameters; 18 Locate by Rotate Name and Rotate Latest.

Besides P11, the server's code never writes these values. Archive does not set Archive Date (4.5); no operation counts the counters (4.13); Create Key Pair does not set NIST Security Category (4.39); Re-key sets neither Rotate Generation nor Rotate Latest (4.56, 4.58), so Locate cannot find the latest key by it; Revoke moves an Active key to Deactivated without a Deactivation Date, though 4.20 lists Revoke among the operations that set it; Revoke stores the current time as Compromise Occurrence Date instead of the value in the request (6.1.51). Register (`ops/register_import_export.rs`) keeps no Key Value Present or Key Value Location (4.32, 4.31), and for a certificate derives no Digital Signature Algorithm or X.509 Certificate Identifier, Issuer or Subject (4.25, 4.71 to 4.73); the Opaque Data Type is kept in the Certificate Type field, so it comes back under the wrong attribute (4.42). Create User drops the Credential Link it is given (`persist_simple_record`), and Cryptographic Parameters is stored by Create and Add Attribute but never returned by `attributes_from_record`. The Certify checks of the Digital Signature Algorithm and X.509 rows were refused because the server is not a certificate authority; that part is only something it does not offer.

### P13. Which key carries the Rotate Date after Re-key

*Whose:* neither. *Rows:* 16 Rotate Date.

The check reads Rotate Date on the new key after Create, Activate and Re-key, and it is not there. The server's code (`ops/rekey.rs`) sets Rotate Date on the replaced key instead. KMIP 3.0 4.55 says only "the time when the Managed Object was rotated", which fits either key. Note that the server's reading back would also go through P11, but Rotate Date is in its tag table, so this row fails only on the choice of key.

### P14. Get returns a Certificate or a Split Key inside a Symmetric Key structure

*Whose:* the server. *Rows:* 4 Certificate; 4 Split Key; 7 Certificate: X.509.

Register of an X.509 certificate and then Get returns Object Type Certificate but the object inside a Symmetric Key structure with a key block. The server's encoder `encode_get_resp` in `kmip30/wire.rs` has branches for public keys, private keys, Secret Data and Opaque Objects only; everything else "falls back to the SymmetricKey wrapper", as its comment says. KMIP 3.0 6.1.25 and section 2.2 give a Certificate its own structure (Certificate Type, Certificate Value) and a Split Key its own. A Split Key registered by the client is also refused by Get with Key Value Not Present, and Signature Verify with a certificate is refused with Permission Denied; those are refusals of the server.

### P15. Import ignores the State and the Key Wrap Type it is given

*Whose:* the server. *Rows:* 1 Import; 15 AES-GCM.

The Import check imports what Export returned, with its State (Active) and Activation Date, and the object comes back Pre-Active. The wrapping checks import a wrapped key with Key Wrap Type Not Wrapped and then Get returns the wrapped bytes as the key. The server's `import_object` stores `state: State::PreActive` always and copies the key value without looking at Key Wrap Type. KMIP 3.0 6.1.31 says "all attributes MUST be set to the supplied values rather than any server generated values". The other checks of the AES-GCM row were refusals (the server wraps only with AES Key Wrap).

### P16. Export returns no object for a key the server generated

*Whose:* the server.

Seen on 2026-12-12; the check of *Re-key* has not used Export since. It did Create, Activate, Re-key, Get of the new key and Export of the old one; the Export response has no object. The server's Export (`ops/register_import_export.rs`) returns `obj.key_material`, which is set only for registered keys; a key made by Create lives in the engine and its record has no material. KMIP 3.0 6.1.24 says Export returns the object together with its attributes. Export of a registered key passes, which agrees with this.

### P17. Multi-part operations do not return a Correlation Value

*Whose:* the server. *Rows:* 5 Correlation Value; 5 Init Indicator; 5 Final Indicator.

Hash, MAC and Encrypt with Init Indicator return no Correlation Value, so the next part cannot be sent. The server's code opens a stream and makes a Correlation Value, but its encoders `encode_hash_resp` and `encode_mac_resp` in `kmip30/wire.rs` write only the Data and the MAC Data. KMIP 3.0 (6.1.30 Hash, 6.1.38 MAC, 6.1.23 Encrypt) has Correlation Value in the response payload. For Encrypt the encoder does write the value, and the cause was not found in the code.

### P18. Locate ignores some attributes instead of refusing them

*Whose:* the server. *Rows:* 1 Locate.

Locate by NIST Key Type, Protection Level or Protection Period also finds the object created without the attribute. The server refuses many other filters cleanly (Unsupported Attribute), which is allowed. These three it neither refuses nor applies; they are also not kept by Create (P10), so nothing could match. KMIP 3.0 6.1.34 says Locate returns the objects whose attributes match all those given.

### P19. Create Credential reads a Hashed Password Credential as a Password Credential

*Whose:* the server. *Rows:* 1 Create Credential.

Create Credential of type Hashed Password with a Hashed Password Credential structure is refused with Missing Data: "requires PasswordCredential structure". The server's `create_credential` treats type 0x05 like Password. KMIP 3.0 2.1.3 defines a Hashed Password Credential structure of its own (user name, timestamp, hashed password). The One Time Password check was refused as unknown, which is only something the server does not offer.

### P20. Object Type of a credential made from a certificate

*Whose:* neither. *Rows:* 1 Create Credential.

Create Credential of type Certificate succeeds, and the check expects the new object's Object Type to be Certificate. The server stores it as a Password Credential (`credential_object_type` in `ops/session_and_auth.rs`). KMIP 3.0 6.1.9 and the Object Type enumeration do not say which type such a credential has; there is no Certificate Credential type. Neither answer is required.

### P21. A ticket still works after Logout

*Whose:* the server's design. *Rows:* 1 Logout.

The check does Login, Logout, and then Query with the old ticket, which must fail; it succeeds. Logout does remove the ticket. But the server runs with its default open authentication: `authenticate_request` in `dispatcher/mod.rs` ignores the credentials in the header when no users are set up, and the client certificate is enough. KMIP lets a server decide how it authenticates, so this is how it was set up, not a fault.

### P22. Query Asynchronous Requests leaves out finished requests not yet polled

*Whose:* the server. *Rows:* 1 Query Asynchronous Requests.

The check sends Create with the Asynchronous Indicator, gets a pending answer, and asks Query Asynchronous Requests for it; none are listed. The server runs the job at once and `query_asynchronous_requests` skips jobs that are Completed. KMIP 3.0 6.1.48 says the server SHOULD report requests "for which results have not yet been obtained via the normal Poll", which includes finished ones. A SHOULD, not a SHALL.

### P23. Query Defaults Information is always empty

*Whose:* the server. *Rows:* 1 Set Defaults.

Set Defaults with a default length for symmetric keys succeeds, but Query with Query Defaults Information returns nothing. The server's `ops/query.rs` always answers an empty list. KMIP 3.0 6.1.47 says it returns the defaults "that the server SHALL use on Cryptographic Objects if the client omits them", and 6.1.60 Set Defaults sets them.

### P25. Query Validations returns no Validation Information

*Whose:* neither. *Rows:* 5 Validation Information.

The check counts Validation Information as supported only if Query Validations returns at least one. The server returns none. KMIP 3.0 6.1.47 says "zero or more Validation Information fields SHALL be returned" and "a server MAY elect to return no validation information". The row only says the server does not offer it.

### P26. The default format of Get is the format of Register

*Whose:* the server. *Rows:* 7 RSA Private Key: PKCS#1; 7 RSA Public Key: PKCS#1; 7 EC Private Key: Transparent EC Private Key; 7 EC Public Key: Transparent EC Public Key.

The checks register a key in one format and Get it without a Key Format Type; they expect the default of KMIP 3.0 4.29 (Table 117: PKCS#1 for RSA keys, the transparent structures for EC keys), which "SHALL be produced by KMIP servers". The server returns the format the key was registered in (PKCS#8, X.509). Section 6.1.25 only says the server SHALL be able to return the registered format, so this reading is open to doubt; it is the same as ESKM's E8.

### P27. The server converts few key formats

*Whose:* neither. *Rows:* 7 RSA Public Key: PKCS#1; 7 EC Private Key: Transparent EC Private Key; 7 EC Public Key: Transparent EC Public Key.

Get or Export asking for a format other than the registered one is refused with Key Format Type Not Supported ("cannot convert stored X509 material to requested Pkcs1", and so on). KMIP 3.0 6.1.25 says "any other format conversion MAY be supported by the server". The refusals are clean and allowed.

### P28. AES-CBC without a Padding Method

*Whose:* neither. *Rows:* 10 AES-CBC (PKCS#5 padding).

This is the note at the end of the existing analysis. The failing check sends AES-256-CBC with no Padding Method and 48 bytes, and expects the server to pad (64 bytes, as OpenSSL does); the server does not pad and returns 48 bytes. KMIP 3.0 4.18 gives no default Padding Method, so both answers are allowed. The checks with Padding Method PKCS5 pass.

### P29. A ChaCha20 key used for ChaCha20-Poly1305

*Whose:* neither. *Rows:* 10 ChaCha20-Poly1305.

The check registers a ChaCha20 key and asks Encrypt with Cryptographic Algorithm ChaCha20Poly1305 in the Cryptographic Parameters; the answer has no Authenticated Encryption Tag. The server's `encrypt_classical` picks the mechanism from the key's own algorithm, so it does plain ChaCha20 and ignores the algorithm in the request. KMIP 3.0 6.1.23 does not say whether the request may name an algorithm other than the key's. A refusal would have been clearer, but nothing requires one. The same check with a ChaCha20Poly1305 key passes.

### P30. Link: not in KMIP 3.0, and the rest refused

*Whose:* neither. *Rows:* 16 Link.

Two checks of this row set the generic Link attribute, which KMIP 3.0 replaced with one attribute for each kind of link (4.35); the suite marks them "not in this version". The other two were refused: Certify (the server is not a certificate authority) and Create Key Pair of EC (not offered). No check shows a fault. The row is marked as failed and not as N/A only because of the refusals.

### P31. One Application Specific Information for each object

*Whose:* the server. *Rows:* 18 Application Specific Information: two instances in one Create; 18 Application Specific Information: in the common attributes of Create Key Pair.

A Create with two Application Specific Information keeps one, and Create Key Pair does not give the private key the one in its common attributes. KMIP 3.0 lets an object have several, one for each namespace, and applies the common attributes to both keys (6.1.11). After a Re-key Key Pair the guard cannot mark the new keys: Add Attribute answers *Attribute Single Valued*. The keys are made and work, and the guard reports `NotMarked`. With this server, put the mark in another place ([where it can go](../agility.md#which-policies-each-object-was-made-under)).

### P32. Ephemeral is not followed

*Whose:* the server. *Rows:* 18 Batch: Decrypt with Ephemeral, then Encrypt of its output.

One message has a *Decrypt* with *Ephemeral* (*Data*) and an *Encrypt* of its output. The new ciphertext is right, but the plaintext comes in the answer too (3.0, 11.21, has it omitted). `Guard::reencrypt` answers with an error. The ESKM does the same in 3.0.

### P33. Rotate Automatic does not rotate a key

*Whose:* the server. *Rows:* 18 Rotate Automatic: a short interval rotates the key.

A key with a *Rotate Interval* of 3 seconds has no replacement 4 seconds later. The server's code stores the attribute and nothing in its operations acts on it.

### P34. Constraints are accepted and not enforced

*Whose:* the server. *Rows:* 18 Set Constraints: a Create outside them is refused.

After *Set Constraints* for symmetric keys of 256 bits, the server created an AES-128 key. Its code keeps what *Set Constraints* sends to answer *Get Constraints* with.

### P35. The group of a closed connection

The check offers only the post-quantum group X25519MLKEM768, asks a *Query*, which is answered, and then asks the client which group was agreed on. With a connection for each request (P1) there is none open to ask. As no other group was offered, the server does have it; the check just could not show it. Since 2026-12-27 it passes.

### P36. Register refuses the name of a destroyed object

*Whose:* the server.

A *Register* with the *Name* of an object already destroyed is refused: `KMIP NonUniqueNameAttribute (0x00000035): Name "..." already assigned to another managed object`. A *Create* with that same name is accepted, whatever the destroyed object was. KMIP 3.0 lets a server keep the attributes of what is destroyed ("the server MAY retain all, some or none of the object attributes"), so either answer alone could be its policy; the two together are not one. Its code looks for the name among every record, destroyed ones included, in *Register*, and not at all in *Create*.

It stops who replaces an object by another of the same name, as a policy kept on the KMS is replaced ([agility.md](../agility.md)). *Delete Attribute* of the *Name* before *Destroy* leaves the name free: tried, and it works. The row *Store: a policy kept in the KMS, and its new version* of the suite `agility` meets it. It was found by the examples of crypto-agility. Verified by hand on 2026-12-22; the server's code.

### P37. A raw RSA public key has a layout of its own

*Whose:* the server. *Rows:* 1 Sign; 5 Signature Data; 9 RSA-2048; 9 RSA-3072; 9 RSA-4096.

The public key of an RSA pair that the server makes comes in the *Key Format Type* *Raw*, and is refused in any other. Its bytes are four that say how long the modulus is, the modulus and the exponent: 263 for RSA-2048. KMIP 3.0 defines for an RSA public key the formats PKCS#1 and X.509 and a transparent structure, and *Raw* as cryptographic key material alone, so no client can know this layout. The key pair is made and signs, but who gets the public key from the server cannot use it. Verified.

### P38. Revoke for another reason than a compromise

*Whose:* neither. *Rows:* 1 Revoke.

After a *Revoke* for *Cessation of Operation* the key is *Deactivated*. KMIP 3.0 says two things: that *Revoke* makes the object *Compromised* (6.1.51; the operation *Deactivate* is there for the other), and that a *Revoke* with the reason of a compromise does (4.67). The check follows the first. A program that wants a key *Deactivated* uses *Deactivate* in 3.0, and with a compromise both readings agree. Verified; the server's code (`ops/revoke.rs`).

### P39. Register does not keep the Original Creation Date

*Whose:* the server. *Rows:* 1 Register.

A key registered with its *Original Creation Date*, as one that comes from another server, does not have it afterwards. KMIP 3.0 4.43 says that the client may set it in a *Register*. A [transfer](../transfer.md) tells it as an attribute that did not arrive. Verified.

### P40. Digested Data is not read

*Whose:* the server. *Rows:* 11 Digested Data (RSA PKCS#1 v1.5, SHA-256).

*Sign* with *Digested Data*, the digest computed by the program, answers with a signature that is not one of the message with that digest. KMIP 3.0 6.1.62 has the field for this. The server's code does not have the name *Digested Data*, so it signs something else and does not say so. Verified, with OpenSSL; the server's code.

What the server does not offer, and refuses cleanly, is in the report and
not repeated here. The most of it: the algorithm EC (it creates no EC key
pairs; ECDSA is the only elliptic curve one), RSA of 1024 bits, AES modes
other than those of its engine, MAC with CMAC (HMAC only), HKDF, keys in
PKCS#8 or X.509 (it gives the raw form), private keys out of its engine
(*Not Extractable*), and *Certify* unless it is set up as a certificate
authority. *Encapsulate* takes only ML-KEM and its hybrids, not RSA.


### Defects found in the verifications

| What | Fixed |
|---|---|
| The Rust verification computed AES-CCM on its own side with `openssl::symm::encrypt_aead`, which sets the length of the tag after the key: OpenSSL then refuses any tag but one of 12 bytes, and the check failed with "the local OpenSSL computation failed" whatever the server did. The other servers refuse CCM, so no published report was wrong. | `verifications/rust/src/local.rs`: the nonce's and the tag's lengths first, as C, Java, Python and Go did. |
| An *Export* response without its object was a "library error" in the Rust verification, and a "wrong result" in the other four. | The Rust one now says what the others say: the object is the server's to send. |
| A server that closes the connection after each answer could not be verified. | `--connection per-request` in the five verifications ([options](../../verifications/README.md)). |
| *Get Constraints* with no constraints set by the client expected none; KMIP 3.0 (6.1.28) returns the constraints being applied, and the server applies its own. | The check passes on any answer, and notes how many constraints the server reports. |
| *Protection Storage Mask* set to 9 had to be read back as 9; KMIP 3.0 (4.50) records which of the requested values were used. | Any of them, and only them, passes. The row still fails here because of P11. |
| *Certify Counter* was read on the private key, which KMIP 3.0 (4.13.1) does not give it (found on the ESKM). | It is read on the public key. |
| The *Link* of a certificate issued from a PKCS#10 request was expected, when the server holds no key to link it to (found on the ESKM). | The row asks a certificate of a public key the server holds. |
| A public key that came as its bytes was told by how many there are, and one of Ed25519 or X25519 has as many as one of SLH-DSA-SHA2-128s: good signatures of the server were called wrong (found here, on 2026-12-27, before it was published). | By the *Cryptographic Algorithm* that its key block says, in the eight. |
| "RSA-OAEP with AES-128-GCM", a scheme of Eviden KMS (formerly Cosmian KMS) and not of KMIP, was tried on every server (found on the ESKM). | Only with `--vendor cosmian`. |

On 2026-12-16 many checks became stricter, as some passed without proof, and
the whole verification was run again on 2026-12-17. Of those that had passed,
these do not any more: *Usage Limits*, *the count goes down with use* (P10);
*Rotate Latest*, *not true on the key that was replaced* (P12); one of
*Locate*; and *Modify Attribute* of one instance, as the server takes only one
*Name*.

<!-- The list below is copied from the report by `cargo xtask server-pages`. -->

## Every check

One line per check: what was sent and, when the check noted something, what the server answered. "pass" without more means every configuration passed the standard way.

### Operations by KMIP version

- <a id="check-1-activate"></a>**Activate**
    - *a Pre-Active key*: pass. Sent: Create; Activate; Get Attributes (State).
- <a id="check-1-add-attribute"></a>**Add Attribute**
    - *a single-valued attribute not yet set*: pass. Sent: Create; Add Attribute (Comment); Get Attributes (Comment).
    - *another instance of a multi-valued attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes (Name).
        - every configuration: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
- <a id="check-1-adjust-attribute"></a>**Adjust Attribute**
    - *increment an Interval*. Sent: Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes.
        - every configuration: server refuses Adjust Attribute: Invalid Message: KMIP InvalidMessage (0x00000004): unexpected item type for tag 0x420162 (Adjustment Value): expected Integer or LongInteger
- <a id="check-1-archive"></a>**Archive**
    - *a key*: pass. Sent: Create; Archive.
- <a id="check-1-cancel"></a>**Cancel**
    - *an unknown Asynchronous Correlation Value*: pass. Sent: Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - noted: the server says the value is not one of its own, as KMIP has it say
- <a id="check-1-certify"></a>**Certify**
    - *a public key, subject as KMIP attributes*. Sent: Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get of the certificate and of the public key; compare the subject and the key.
        - every configuration: server refuses Certify: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *a PKCS#10 certificate request, signed by an issuer on the server*. Sent: Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; the subject and the public key are those of the request; verify the signature with the issuer's certificate.
        - every configuration: server refuses Certify: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *a PKCS#10 certificate request, signed by an authority of the server*. Sent: Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject and the public key are those of the request.
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
- <a id="check-1-check"></a>**Check**
    - *Cryptographic Usage Mask*: pass. Sent: Create (Encrypt\|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, or return a mask and no Unique Identifier).
        - noted: Check (Sign) refused with Incompatible Cryptographic Usage Mask
- <a id="check-1-create"></a>**Create**
    - *AES-256 symmetric key*: pass. Sent: Create (Symmetric Key, AES, 256, Encrypt\|Decrypt, Name); Get; Get Attributes (State).
- <a id="check-1-create-credential"></a>**Create Credential**
    - *a password*: pass. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
    - *a device*: pass. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - every configuration: server refuses Create Credential: Invalid Field: KMIP InvalidField (0x00000007): Credential Type 0x4 unknown
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - every configuration: server refuses Create Credential: Missing Data: KMIP MissingData (0x00000006): CredentialType 0x5 requires PasswordCredential structure
    - *a certificate*. Sent: Create Credential (Certificate: X.509); Get Attributes (Object Type).
        - every configuration: wrong result: the Object Type is not Certificate
- <a id="check-1-create-group"></a>**Create Group**
    - *with a Name*: pass. Sent: Create Group (Name); Get Attributes (Object Type).
- <a id="check-1-create-key-pair"></a>**Create Key Pair**
    - *RSA-2048*. Sent: Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link).
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
- <a id="check-1-create-split-key"></a>**Create Split Key**
    - *a new key, XOR*: pass. Sent: Create Split Key (3 parts, threshold 3, XOR, AES-256); Get Attributes (Object Type) of each part.
    - *an existing key, XOR*: pass. Sent: Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); Get Attributes of each part (Object Type).
    - *a new key, Polynomial Sharing GF(2^8)*: pass. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^8), AES-256); Get Attributes (Object Type) of each part.
    - *a new key, Polynomial Sharing GF(2^16)*: pass. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing GF(2^16), AES-256); Get Attributes (Object Type) of each part.
    - *a new key, Polynomial Sharing Prime Field*: pass. Sent: Create Split Key (5 parts, threshold 3, Polynomial Sharing Prime Field, AES-256); Get Attributes (Object Type) of each part.
- <a id="check-1-create-user"></a>**Create User**
    - *with a password*: pass. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
- <a id="check-1-deactivate"></a>**Deactivate**
    - *an Active key*: pass. Sent: Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State).
- <a id="check-1-decapsulate"></a>**Decapsulate**
    - *ML-KEM-768*: pass. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate; Decapsulate with the private key; Get both Secret Data, which must be two objects with the same secret.
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate; Decapsulate with the private key; Get both Secret Data, which must be two objects with the same secret.
        - every configuration: server refuses Encapsulate: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Encapsulate requires an ML-KEM, composite ML-KEM, hybrid KEM, classical ECDH/X25519/X448, FrodoKEM, or Classic McEliece key; Rsa is not
- <a id="check-1-decrypt"></a>**Decrypt**
    - *AES-256-GCM, encrypted here*: pass. Sent: Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag).
- <a id="check-1-delegated-login"></a>**Delegated Login**
    - *rights over one operation*. Sent: Delegated Login (Rights: Operations [Get]).
        - every configuration: server refuses Delegated Login: Operation Not Supported: KMIP OperationNotSupported (0x00000005): operation DelegatedLogin is not supported by this server
- <a id="check-1-delete-attribute"></a>**Delete Attribute**
    - *by Attribute Reference*. Sent: Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute Reference: Comment); Get Attributes.
        - every configuration: server refuses Delete Attribute: Item Not Found: KMIP ItemNotFound (0x00000001): attribute Comment not present on urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Delete Attribute: Item Not Found: KMIP ItemNotFound (0x00000001): attribute Comment not present on urn:pqctoday:obj:\<id\>
    - *by Current Attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute (Current Attribute: the second Name); Get Attributes.
        - every configuration: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
- <a id="check-1-derive-key"></a>**Derive Key**
    - *PBKDF2 with HMAC-SHA256*: pass. Sent: Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL.
- <a id="check-1-destroy"></a>**Destroy**
    - *a Pre-Active key*: pass. Sent: Create; Get; Destroy; Get (must fail); Get Attributes (State).
        - noted: Get after Destroy: Object Destroyed
    - *an Active key is refused*: pass. Sent: Create; Activate; Destroy (must fail).
        - noted: refused with Wrong Key Lifecycle State
- <a id="check-1-discover-versions"></a>**Discover Versions**
    - *without a list*: pass. Sent: Discover Versions with no Protocol Version.
        - noted: versions: 3.0
    - *with the client's list*: pass. Sent: Discover Versions with Protocol Version 3.0, 2.1, 2.0.
- <a id="check-1-encapsulate"></a>**Encapsulate**
    - *ML-KEM-768*: pass. Sent: Create Key Pair (ML-KEM-768); Activate; Encapsulate with the public key (1088 bytes of Data); Get the new Secret Data.
        - noted: 1088 bytes encapsulated
    - *RSA-2048, RSASVE*. Sent: Create Key Pair (RSA-2048, RSASVE); Activate; Encapsulate with the public key (256 bytes of Data); Get the new Secret Data.
        - every configuration: server refuses Encapsulate: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Encapsulate requires an ML-KEM, composite ML-KEM, hybrid KEM, classical ECDH/X25519/X448, FrodoKEM, or Classic McEliece key; Rsa is not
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
        - noted: attributes: Unique Identifier, Object Type, Cryptographic Algorithm, Cryptographic Usage Mask, State, Initial Date, Cryptographic Length, Name, Sensitive, Always Sensitive, Extractable, Never Extractable, Fresh, Object Class, Key Format Type, Digest, Random Number Generator, Last Change Date, Original Creation Date, Short Unique Identifier, Protection Storage Mask, Lease Time
- <a id="check-1-get-attributes"></a>**Get Attributes**
    - *named attributes*: pass. Sent: Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Name, Object Type).
    - *all attributes, as the library reads them*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Unique Identifier, Object Type, Cryptographic Algorithm, Cryptographic Usage Mask, State, Initial Date, Cryptographic Length, Name, Last Change Date, Original Creation Date, Sensitive, Extractable, Always Sensitive, Never Extractable, Fresh, Short Unique Identifier, Object Class, Key Format Type, Lease Time, Protection Storage Mask, Digest, Random Number Generator
    - *all attributes, accepting a Text String as Short Unique Identifier*: pass. Sent: Create; Get Attributes with no Attribute Reference.
        - noted: attributes: Unique Identifier, Object Type, Cryptographic Algorithm, Cryptographic Usage Mask, State, Initial Date, Cryptographic Length, Name, Last Change Date, Original Creation Date, Sensitive, Extractable, Always Sensitive, Never Extractable, Fresh, Short Unique Identifier, Object Class, Key Format Type, Lease Time, Protection Storage Mask, Digest, Random Number Generator
- <a id="check-1-get-constraints"></a>**Get Constraints**
    - *with no constraints set by the client*: pass. Sent: Get Constraints.
        - noted: 5 constraints of the server
- <a id="check-1-get-usage-allocation"></a>**Get Usage Allocation**
    - *a key with Usage Limits*. Sent: Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10).
        - every configuration: server refuses Get Usage Allocation: Attribute Not Found: KMIP AttributeNotFound (0x00000021): UID "urn:pqctoday:obj:\<id\>" has no Usage Limits attribute
        - noted: the standard way: server refuses Get Usage Allocation: Attribute Not Found: KMIP AttributeNotFound (0x00000021): UID "urn:pqctoday:obj:\<id\>" has no Usage Limits attribute
- <a id="check-1-hash"></a>**Hash**
    - *SHA-256*: pass. Sent: Hash (SHA-256); compare with OpenSSL.
- <a id="check-1-import"></a>**Import**
    - *what Export returned, under a new identifier*. Sent: Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes.
        - every configuration: wrong result: the State is Pre-Active, expected Active
    - *Replace Existing*: pass. Sent: Import (new identifier); Import again with Replace Existing and other material; Get.
        - noted: a second Import without Replace Existing: Object Already Exists
    - *a Deactivated key of another server, with its dates*. Sent: Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation Date; Alternative Name); Get Attributes.
        - every configuration: wrong result: Import did not keep State, Initial Date, Activation Date, Deactivation Date, Alternative Name
- <a id="check-1-interop"></a>**Interop**
    - *Begin*. Sent: Interop (Begin, an identifier).
        - every configuration: server refuses Interop: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Interop is disabled; §6.1.32 forbids it on a production server (start with --enable-interop for conformance runs)
- <a id="check-1-join-split-key"></a>**Join Split Key**
    - *the threshold of the parts of an existing key, XOR*. Sent: Register (AES-256); Create Split Key (of that key, 3 parts, threshold 3, XOR); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
        - noted: the standard way: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^8)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^8)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
        - noted: the standard way: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
    - *the threshold of the parts of an existing key, Polynomial Sharing GF(2^16)*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing GF(2^16)); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
        - noted: the standard way: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
    - *the threshold of the parts of an existing key, Polynomial Sharing Prime Field*. Sent: Register (AES-256); Create Split Key (of that key, 5 parts, threshold 3, Polynomial Sharing Prime Field); Join Split Key (3 parts); Get; compare.
        - every configuration: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
        - noted: the standard way: server refuses Create Split Key: Item Not Found: KMIP ItemNotFound (0x00000001): UID "urn:pqctoday:obj:\<id\>" not found
- <a id="check-1-locate"></a>**Locate**
    - *by Name*: pass. Sent: Create with a Name; Locate (Name).
    - *by several attributes*. Sent: Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); Locate (Name and another value of each of the other three in turn, which must find nothing).
        - every configuration: server refuses Locate: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x2 for Cryptographic Algorithm
    - *Maximum Items and Offset Items*: pass. Sent: Create three keys with one Application Specific Information; Locate (the attribute) with Maximum Items 2, then Offset Items 2.
        - noted: Located Items: None
    - *without Maximum Items: the server's own limit, and Offset Items past it*: pass. Sent: Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate again with Offset Items.
        - noted: 0 identifiers, without Located Items: a limit of the server cannot be seen
    - *by State*: pass. Sent: Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active).
    - *by Activation Date*: pass. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Create another without it; Locate (the attribute).
    - *by Alternative Name*. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by AlternativeName is not supported by this server; refusing rather than returning over-broad results
    - *by Application Specific Information*: pass. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Create another without it; Locate (the attribute).
    - *by Comment*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Comment is not supported by this server; refusing rather than returning over-broad results
    - *by Contact Information*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by ContactInformation is not supported by this server; refusing rather than returning over-broad results
    - *by Cryptographic Parameters*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by CryptographicParameters is not supported by this server; refusing rather than returning over-broad results
    - *by Cryptographic Usage Mask*: pass. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Create another without it; Locate (the attribute).
    - *by Deactivation Date*: pass. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Create another without it; Locate (the attribute).
    - *by Description*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Description is not supported by this server; refusing rather than returning over-broad results
    - *by Extractable*. Sent: Create (AES-256, the attribute Extractable(false)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Extractable is not supported by this server; refusing rather than returning over-broad results
    - *by Link*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Create another without it; Locate (the attribute).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
    - *by NIST Key Type*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Object Group*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Create another without it; Locate (the attribute).
        - every configuration: not in this version: Object Group does not exist in KMIP 3.0
    - *by PKCS#12 Friendly Name*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Pkcs12FriendlyName is not supported by this server; refusing rather than returning over-broad results
    - *by Process Start Date*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate does not find the object (0 others found)
    - *by Protect Stop Date*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate does not find the object (0 others found)
    - *by Protection Level*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Period*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Protection Storage Mask*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Create another without it; Locate (the attribute).
        - every configuration: wrong result: Locate also finds the object that does not have the attribute
    - *by Quantum Safe*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: General Failure: KMIP GeneralFailure (0x00000100): QuantumSafe=true claimed for non-PQC algorithm Aes
    - *by Rotate Automatic*. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by RotateAutomatic is not supported by this server; refusing rather than returning over-broad results
    - *by Rotate Interval*. Sent: Create (AES-256, the attribute RotateInterval(86400)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by RotateInterval is not supported by this server; refusing rather than returning over-broad results
    - *by Rotate Name*: pass. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Create another without it; Locate (the attribute).
    - *by Rotate Offset*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unexpected item type for tag 0x42016c (Rotate Offset): expected Integer
    - *by Sensitive*. Sent: Create (AES-256, the attribute Sensitive(true)); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by Sensitive is not supported by this server; refusing rather than returning over-broad results
    - *by Usage Limits*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Create another without it; Locate (the attribute).
        - every configuration: server refuses Locate: Unsupported Attribute: KMIP UnsupportedAttribute (0x0000001f): Locate: filtering by UsageLimits is not supported by this server; refusing rather than returning over-broad results
    - *by Vendor Attribute*: pass. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Create another without it; Locate (the attribute).
- <a id="check-1-log"></a>**Log**
    - *a message*: pass. Sent: Log with a Log Message.
- <a id="check-1-login"></a>**Login**
    - *a ticket that authenticates later requests*: pass. Sent: Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); Create with the Ticket as the only Credential.
        - noted: the server also does it without a Credential (it knows the client by its TLS certificate, or asks for none): that it reads the ticket is not proved
        - noted: ticket of 16 bytes
- <a id="check-1-logout"></a>**Logout**
    - *the ticket stops working*. Sent: Login; Create with the Ticket as the only Credential; Logout (Ticket); the same Create (must fail).
        - every configuration: wrong result: the ticket still works after Logout
- <a id="check-1-mac"></a>**MAC**
    - *HMAC-SHA256*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
- <a id="check-1-mac-verify"></a>**MAC Verify**
    - *HMAC-SHA256, computed here*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data).
- <a id="check-1-modify-attribute"></a>**Modify Attribute**
    - *a single-valued attribute*: pass. Sent: Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes.
    - *one instance of a multi-valued attribute*. Sent: Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute (Current Attribute: the first Name, New Attribute: a third Name); Get Attributes.
        - every configuration: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
- <a id="check-1-notify"></a>**Notify**
    - *sent by the client*. Sent: Notify (Unique Identifier, Attributes: State) as a client request.
        - every configuration: server refuses Notify: Operation Not Supported: KMIP OperationNotSupported (0x00000005): operation Notify is not supported by this server
- <a id="check-1-obliterate"></a>**Obliterate**
    - *a Pre-Active key*: pass. Sent: Create; Obliterate; Get Attributes (State), which must not find the object.
        - noted: Get Attributes after Obliterate: Item Not Found
- <a id="check-1-obtain-lease"></a>**Obtain Lease**
    - *a key*: pass. Sent: Create; Obtain Lease.
- <a id="check-1-pkcs11"></a>**PKCS#11**
    - *C_Initialize*. Sent: PKCS#11 (Function 1, C_Initialize).
        - every configuration: library error at PKCS#11: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: PKCS#11 Return Code must be a Enumeration, found a Integer
- <a id="check-1-ping"></a>**Ping**
    - *plain*: pass. Sent: Ping.
- <a id="check-1-poll"></a>**Poll**
    - *an unknown Asynchronous Correlation Value*: pass. Sent: Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - noted: the server says the value is not one of its own, as KMIP has it say
- <a id="check-1-process"></a>**Process**
    - *an unknown Asynchronous Correlation Value*: pass. Sent: Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own.
        - noted: the server says the value is not one of its own, as KMIP has it say
    - *a pending Create*: pass. Sent: Create (Asynchronous Indicator Mandatory); Process; Poll, whose answer must be that of the Create, and not Operation Pending.
- <a id="check-1-put"></a>**Put**
    - *sent by the client*. Sent: Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request.
        - every configuration: server refuses Put: Operation Not Supported: KMIP OperationNotSupported (0x00000005): operation Put is not supported by this server
- <a id="check-1-query"></a>**Query**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Query, Create, Create Key Pair, Get, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Set Attribute, Adjust Attribute, Locate, Activate, Revoke, Destroy, Encrypt, Decrypt, Sign, Signature Verify, Encapsulate, Decapsulate, Interop, Register, Import, Export, Deactivate, Check, Obtain Lease, Archive, Recover, Create Split Key, Join Split Key, Obliterate, Discover Versions, Ping, MAC, MAC Verify, Hash, Create Credential, Create Group, Create User, Log, Login, Logout, RNG Retrieve, RNG Seed, PKCS#11, Get Usage Allocation, Get Constraints, Set Constraints, Set Defaults, Set Endpoint Role, Derive Key, Re-key, Re-key Key Pair, Validate, Certify, Re-certify, Poll, Cancel, Process, Query Asynchronous Requests
        - noted: object types: Certificate, Symmetric Key, Public Key, Private Key, Secret Data, Opaque Object, Split Key, User, Group, Password Credential, Device Credential, One Time Password Credential, Hashed Password Credential
        - noted: vendor: Some("pqctoday-hsm")
    - *Query Application Namespaces*: pass. Sent: Query with Query Application Namespaces.
    - *Query Extension List*. Sent: Query with Query Extension List.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
    - *Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
    - *Query Attestation Types*: pass. Sent: Query with Query Attestation Types.
    - *Query RNGs*: pass. Sent: Query with Query RNGs.
    - *Query Validations*: pass. Sent: Query with Query Validations.
    - *Query Profiles*: pass. Sent: Query with Query Profiles.
    - *Query Capabilities*: pass. Sent: Query with Query Capabilities.
    - *Query Client Registration Methods*: pass. Sent: Query with Query Client Registration Methods.
    - *Query Defaults Information*: pass. Sent: Query with Query Defaults Information.
    - *Query Storage Protection Masks*. Sent: Query with Query Storage Protection Masks.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: unexpected Protection Storage Mask in Response Payload
    - *Query Credential Information*: pass. Sent: Query with Query Credential Information.
- <a id="check-1-query-asynchronous-requests"></a>**Query Asynchronous Requests**
    - *all requests*: pass. Sent: Query Asynchronous Requests with no filter.
    - *a pending Create is listed*. Sent: Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation Value); Poll, whose answer must be that of the Create.
        - every configuration: wrong result: 0 requests are listed, none of them the pending Create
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
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
- <a id="check-1-re-key"></a>**Re-key**
    - *an Active AES key*: pass. Sent: Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both.
        - noted: State of the old key: Deactivated
    - *with an Offset*: pass. Sent: Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, Activation Date).
        - noted: State of the new key: Pre-Active
- <a id="check-1-re-key-key-pair"></a>**Re-key Key Pair**
    - *an Active RSA-2048 pair*: pass. Sent: Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old private keys.
- <a id="check-1-recover"></a>**Recover**
    - *a key*: pass. Sent: Create; Archive; Recover; Get.
- <a id="check-1-register"></a>**Register**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
    - *a key of another server, with its dates and an Alternative Name*. Sent: Register (AES-256; Activation Date in the past, Original Creation Date, Alternative Name); Get Attributes; Locate (Alternative Name).
        - every configuration: wrong result: Register did not keep Original Creation Date
- <a id="check-1-revoke"></a>**Revoke**
    - *Cessation of Operation*. Sent: Create; Activate; Revoke (Cessation of Operation); Get Attributes (State).
        - every configuration: wrong result: the State is Deactivated, expected Compromised
    - *Key Compromise with a Compromise Occurrence Date*: pass. Sent: Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (State).
- <a id="check-1-set-attribute"></a>**Set Attribute**
    - *replace the value of an attribute*: pass. Sent: Create; Set Attribute (Description) twice; Get Attributes (Description).
- <a id="check-1-set-constraints"></a>**Set Constraints**
    - *a constraint every object of this suite satisfies, then those of before*: pass. Sent: Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; Set Constraints (those of before, none or else empty); Get Constraints.
- <a id="check-1-set-defaults"></a>**Set Defaults**
    - *a default Cryptographic Length for symmetric keys*: pass. Sent: Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (those of before, or none); Query (Query Defaults Information).
    - *Query Defaults Information returns them*. Sent: Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (those of before, or none); Query (Query Defaults Information).
        - every configuration: wrong result: Query Defaults Information does not return the default that was set
- <a id="check-1-set-endpoint-role"></a>**Set Endpoint Role**
    - *the client asks to be the server*: pass. Sent: Set Endpoint Role (Server).
- <a id="check-1-sign"></a>**Sign**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - every configuration: wrong result: the public key came as 263 bytes, of no known algorithm
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-1-signature-verify"></a>**Signature Verify**
    - *RSA-2048, RSASSA-PSS with SHA-256, signed here*: pass. Sent: Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then altered data).
- <a id="check-1-validate"></a>**Validate**
    - *a certificate in the request*: pass. Sent: Validate (Certificate: self-signed, made here, or else one the server issued); Validate of the same with its signature altered (must not be Valid).
        - noted: Validity Indicator: Valid
        - noted: Validity Indicator: Invalid
    - *a certificate on the server*. Sent: Certify; Validate (Unique Identifier); Get; Register the certificate with its signature altered; Validate (its Unique Identifier; must not be Valid).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
### Messages: batches and the Asynchronous Indicator

- <a id="check-2-batch-several-operations-in-one-message"></a>**Batch: several operations in one message**
    - *Create, Create and Query*: pass. Sent: One message with Create (AES-256), Create (AES-128) and Query (Query Operations); then Get of each key.
- <a id="check-2-batch-id-placeholder"></a>**Batch: ID Placeholder**
    - *written as the Unique Identifier Enumeration value ID Placeholder*: pass. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes (State).
    - *by leaving the Unique Identifier out*. Sent: One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes (State).
        - every configuration: not in this version: KMIP 3.0 requires the Unique Identifier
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
    - *on a Query*: pass. Sent: Query (Query Operations) with a Maximum Response Size of 64 bytes, which no answer fits: it must be refused with Response Too Large.
- <a id="check-2-client-correlation-value"></a>**Client Correlation Value**
    - *on a Query*: pass. Sent: Query (Query Operations) with a Client Correlation Value.
- <a id="check-2-message-extension"></a>**Message Extension**
    - *not critical*: pass. Sent: Query (Query Operations) with a Message Extension of an unknown vendor, which is not critical: the server may pass over it.
        - noted: the server passed over the extension
    - *critical*: pass. Sent: Query (Query Operations) with a Message Extension of an unknown vendor, which is critical: the server must refuse the message.
        - noted: the server refused the message: Invalid Message
### Connection: TLS and the network

- <a id="check-3-tls-12"></a>**TLS 1.2**
    - *nothing newer offered*. Sent: Query (Server Information), offering TLS 1.2 at most.
        - every configuration: transport error at connect as the check asks: KMIPKit: the TLS handshake failed: the other end refused it (tlsv1 alert protocol version)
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
        - every configuration: library error at Get: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: invalid Object Type: it is Certificate, and the object is a Symmetric Key
- <a id="check-4-certificate-request"></a>**Certificate Request**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Missing Data: KMIP MissingData (0x00000006): Register requires CryptographicAlgorithm (in Attributes or KeyBlock)
- <a id="check-4-symmetric-key"></a>**Symmetric Key**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES-256); Get.
    - *Register and Get*: pass. Sent: Register (Symmetric Key, Raw); Get.
- <a id="check-4-public-key"></a>**Public Key**
    - *Create Key Pair and Get*. Sent: Create Key Pair (RSA 2048); Get the private key.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
    - *Register and Get*: pass. Sent: Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get.
- <a id="check-4-private-key"></a>**Private Key**
    - *Create Key Pair and Get*. Sent: Create Key Pair (RSA 2048); Get the private key.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
    - *Register and Get*: pass. Sent: Register (Private Key, RSA 2048, PKCS#8); Get.
- <a id="check-4-split-key"></a>**Split Key**
    - *Get a part that Create Split Key made*. Sent: Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part.
        - every configuration: library error at Get: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: invalid Object Type: it is Split Key, and the object is a Symmetric Key
    - *Register and Get*. Sent: Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get.
        - every configuration: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
- <a id="check-4-secret-data"></a>**Secret Data**
    - *Register and Get*: pass. Sent: Register (Secret Data, Password, Raw); Get.
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - every configuration: server refuses Create: Missing Data: KMIP MissingData (0x00000006): no CryptographicAlgorithm in template and policy supplied no default
- <a id="check-4-opaque-object"></a>**Opaque Object**
    - *Register and Get*: pass. Sent: Register (Opaque Object, a vendor Opaque Data Type); Get.
- <a id="check-4-pgp-key"></a>**PGP Key**
    - *Create, Get, and Register what Get returned*. Sent: Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get.
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create supports SymmetricKey \| SecretData only; got PgpKey
    - *Register a key block made here*: pass. Sent: Register (PGP Key, version 4, Raw key block with arbitrary bytes).
        - noted: refused as not an OpenPGP key: Missing Data: KMIP MissingData (0x00000006): Register requires CryptographicAlgorithm (in Attributes or KeyBlock)
- <a id="check-4-user"></a>**User**
    - *with a password*: pass. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type).
- <a id="check-4-group"></a>**Group**
    - *with a Name*: pass. Sent: Create Group (Name); Get Attributes (Object Type).
- <a id="check-4-password-credential"></a>**Password Credential**
    - *a password*: pass. Sent: Create Credential (Password Credential); Get Attributes (Object Type).
- <a id="check-4-device-credential"></a>**Device Credential**
    - *a device*: pass. Sent: Create Credential (Device Credential); Get Attributes (Object Type).
- <a id="check-4-one-time-password-credential"></a>**One Time Password Credential**
    - *a one time password (TOTP)*. Sent: Create Credential (One Time Password Credential); Get Attributes (Object Type).
        - every configuration: server refuses Create Credential: Invalid Field: KMIP InvalidField (0x00000007): Credential Type 0x4 unknown
- <a id="check-4-hashed-password-credential"></a>**Hashed Password Credential**
    - *a hashed password*. Sent: Create Credential (Hashed Password Credential); Get Attributes (Object Type).
        - every configuration: server refuses Create Credential: Missing Data: KMIP MissingData (0x00000006): CredentialType 0x5 requires PasswordCredential structure
### Base objects

- <a id="check-5-attribute"></a>**Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
- <a id="check-5-credential"></a>**Credential**
    - *a ticket that authenticates later requests*: pass. Sent: Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); Create with the Ticket as the only Credential.
        - noted: the server also does it without a Credential (it knows the client by its TLS certificate, or asks for none): that it reads the ticket is not proved
        - noted: ticket of 16 bytes
    - *Username and Password in the request header*: pass. Sent: Query with a Credential (Username and Password).
    - *Device in the request header*: pass. Sent: Query with a Credential (Device: serial number, password, device, network, machine and media identifiers).
    - *none in the request header*: pass. Sent: Query (Server Information) without a Credential, even if --username gives one.
        - noted: no request of this run has a Credential (no --username)
- <a id="check-5-key-block"></a>**Key Block**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- <a id="check-5-key-value"></a>**Key Value**
    - *AES-256 symmetric key*: pass. Sent: Register (Symmetric Key, Raw key block); Get.
- <a id="check-5-key-wrapping-data"></a>**Key Wrapping Data**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: Key Wrapping Data says TTLV Encoding (it has no Encoding Option), and the key is wrapped with No Encoding
- <a id="check-5-key-wrapping-specification"></a>**Key Wrapping Specification**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: Key Wrapping Data says TTLV Encoding (it has no Encoding Option), and the key is wrapped with No Encoding
- <a id="check-5-server-information"></a>**Server Information**
    - *operations, objects, server information*: pass. Sent: Query with Query Operations, Query Objects, Query Server Information.
        - noted: operations: Query, Create, Create Key Pair, Get, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Set Attribute, Adjust Attribute, Locate, Activate, Revoke, Destroy, Encrypt, Decrypt, Sign, Signature Verify, Encapsulate, Decapsulate, Interop, Register, Import, Export, Deactivate, Check, Obtain Lease, Archive, Recover, Create Split Key, Join Split Key, Obliterate, Discover Versions, Ping, MAC, MAC Verify, Hash, Create Credential, Create Group, Create User, Log, Login, Logout, RNG Retrieve, RNG Seed, PKCS#11, Get Usage Allocation, Get Constraints, Set Constraints, Set Defaults, Set Endpoint Role, Derive Key, Re-key, Re-key Key Pair, Validate, Certify, Re-certify, Poll, Cancel, Process, Query Asynchronous Requests
        - noted: object types: Certificate, Symmetric Key, Public Key, Private Key, Secret Data, Opaque Object, Split Key, User, Group, Password Credential, Device Credential, One Time Password Credential, Hashed Password Credential
        - noted: vendor: Some("pqctoday-hsm")
- <a id="check-5-extension-information"></a>**Extension Information**
    - *returned by Query Extension List*. Sent: Query with Query Extension List.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
    - *returned by Query Extension Map*. Sent: Query with Query Extension Map.
        - every configuration: library error at Query: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: Extension Type must be a Enumeration, found a Integer
- <a id="check-5-data"></a>**Data**
    - *AES-256-GCM, IV from the server*: pass. Sent: Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL.
- <a id="check-5-data-length"></a>**Data Length**
    - *32 bytes*: pass. Sent: RNG Retrieve (Data Length 32), twice.
- <a id="check-5-signature-data"></a>**Signature Data**
    - *RSA-2048, RSASSA-PSS with SHA-256*. Sent: Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL.
        - every configuration: wrong result: the public key came as 263 bytes, of no known algorithm
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-5-mac-data"></a>**MAC Data**
    - *HMAC-SHA256*: pass. Sent: Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL.
- <a id="check-5-nonce"></a>**Nonce**
    - *IV/Counter/Nonce given by the client*: pass. Sent: Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL.
- <a id="check-5-correlation-value"></a>**Correlation Value**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
- <a id="check-5-init-indicator"></a>**Init Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
- <a id="check-5-final-indicator"></a>**Final Indicator**
    - *Hash in three parts*. Sent: Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash (Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc".
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *MAC in three parts*. Sent: Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
    - *Encrypt and Decrypt in parts (AES-256-CBC)*. Sent: Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL.
        - every configuration: wrong result: no Correlation Value after Init Indicator
- <a id="check-5-rng-parameters"></a>**RNG Parameters**
    - *returned by Query RNGs*: pass. Sent: Query with Query RNGs.
- <a id="check-5-profile-information"></a>**Profile Information**
    - *returned by Query Profiles*: pass. Sent: Query with Query Profiles.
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
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentRsaPrivateKey material to requested Pkcs8
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
- <a id="check-6-rsa-public-key"></a>**RSA Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA Public Key).
        - noted: the server refuses the public key in X.509: read as it gives it, Transparent RSA Public Key
- <a id="check-6-dh-private-key"></a>**DH Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xd for Cryptographic Algorithm
- <a id="check-6-dh-public-key"></a>**DH Public Key**
    - *Register in this structure and Get*. Sent: Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get.
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xd for Cryptographic Algorithm
- <a id="check-6-ec-private-key"></a>**EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentEcPrivateKey material to requested Pkcs8
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- <a id="check-6-ec-public-key"></a>**EC Public Key**
    - *Get a key the server generated*. Sent: Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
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
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested OpaqueObject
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
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentRsaPrivateKey material to requested Pkcs8
    - *Get and Export asking for the format*. Sent: Register (RSA private key, PKCS#8); Get (Key Format Type Transparent RSA Private Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Pkcs8 material to requested TransparentRsaPrivateKey
- <a id="check-7-rsa-public-key-pkcs1"></a>**RSA Public Key: PKCS#1**
    - *the default format of Get*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected PKCS#1
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#1); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs1
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, PKCS#1 RSAPublicKey); Get (X.509).
        - noted: the server refuses the public key in X.509: read as it gives it, PKCS#1
- <a id="check-7-rsa-public-key-pkcs8"></a>**RSA Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: not in this version: KMIP has PKCS#8 for private keys only (server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs8)
        - noted: the standard way: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs8
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509).
        - noted: the server refuses the public key in X.509 and gives it as PKCS#8, a name KMIP has for private keys only
- <a id="check-7-rsa-public-key-transparent-rsa-public-key"></a>**RSA Public Key: Transparent RSA Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA Public Key).
        - noted: the server refuses the public key in X.509: read as it gives it, Transparent RSA Public Key
    - *Get and Export asking for the format*. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent RSA Public Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentRsaPublicKey
- <a id="check-7-rsa-public-key-x509"></a>**RSA Public Key: X.509**
    - *Get and Export asking for the format*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (the same).
- <a id="check-7-ec-private-key-transparent-ec-private-key"></a>**EC Private Key: Transparent EC Private Key**
    - *Register in this structure and Get*. Sent: Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored TransparentEcPrivateKey material to requested Pkcs8
    - *the default format of Get*. Sent: Register (EC P-256 private key, PKCS#8); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format PKCS#8, expected Transparent EC Private Key
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type Transparent EC Private Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Pkcs8 material to requested TransparentEcPrivateKey
- <a id="check-7-ec-private-key-pkcs8"></a>**EC Private Key: PKCS#8**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type PKCS#8); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 private key, PKCS#8); Get (PKCS#8).
- <a id="check-7-ec-private-key-ecprivatekey"></a>**EC Private Key: ECPrivateKey**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 private key, PKCS#8); Get (Key Format Type ECPrivateKey); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Pkcs8 material to requested EcPrivateKey
    - *Register in the format and Get*. Sent: Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored EcPrivateKey material to requested Pkcs8
- <a id="check-7-ec-public-key-transparent-ec-public-key"></a>**EC Public Key: Transparent EC Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key).
    - *the default format of Get*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type.
        - every configuration: wrong result: the key came in the format X.509, expected Transparent EC Public Key
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type Transparent EC Public Key); Export (the same).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentEcPublicKey
- <a id="check-7-ec-public-key-pkcs8"></a>**EC Public Key: PKCS#8**
    - *Get and Export asking for the format*. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type PKCS#8); Export (the same).
        - every configuration: not in this version: KMIP has PKCS#8 for private keys only (server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs8)
        - noted: the standard way: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested Pkcs8
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509).
        - noted: the server refuses the public key in X.509 and gives it as PKCS#8, a name KMIP has for private keys only
- <a id="check-7-ec-public-key-x509"></a>**EC Public Key: X.509**
    - *Get and Export asking for the format*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type X.509); Export (the same).
    - *Register in the format and Get*: pass. Sent: Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (the same).
- <a id="check-7-dsa-private-key-transparent-dsa-private-key"></a>**DSA Private Key: Transparent DSA Private Key**
    - *Register in this structure and Get*: pass. Sent: Register (Private Key, Transparent DSA Private Key, 2048 bits); Get.
- <a id="check-7-dsa-public-key-transparent-dsa-public-key"></a>**DSA Public Key: Transparent DSA Public Key**
    - *Register in this structure and Get*: pass. Sent: Register (Public Key, Transparent DSA Public Key, 2048 bits); Get.
- <a id="check-7-certificate-x509"></a>**Certificate: X.509**
    - *Register and Get*. Sent: Register (Certificate, X.509 DER); Get.
        - every configuration: library error at Get: the response cannot be read: KMIPKit: the server's answer is not valid KMIP: invalid Object Type: it is Certificate, and the object is a Symmetric Key
    - *Signature Verify with a registered certificate*. Sent: Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier (valid, then altered data).
        - every configuration: server refuses Signature Verify: Permission Denied: KMIP PermissionDenied (0x0000000c): Verify: CKA_SIGN/CKA_ENCAPSULATE/etc. denied
- <a id="check-7-certificate-request-pkcs10"></a>**Certificate Request: PKCS#10**
    - *Register and Get*. Sent: Register (Certificate Request, PKCS#10 DER); Get.
        - every configuration: server refuses Register: Missing Data: KMIP MissingData (0x00000006): Register requires CryptographicAlgorithm (in Attributes or KeyBlock)
- <a id="check-7-private-key-pkcs12"></a>**Private Key: PKCS#12**
    - *Import an archive with a key and its certificate*. Sent: Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link); Get of the certificate it links to, which must be the one of the archive.
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Pkcs12 material to requested Pkcs8
- <a id="check-7-ml-kem-private-key-seed-private-key"></a>**ML-KEM Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: Seed Private Key).
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
    - *registered*. Sent: Register (a private key of ML-KEM-768, Seed Private Key); Get (the same); if it does not leave the server, Encapsulate with its public key and Decapsulate with it.
        - every configuration: server refuses Register: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): ML-KEM-768 Register: engine import supports KeyFormatType Raw (0x01) only, got 0x18
- <a id="check-7-ml-kem-private-key-pkcs8"></a>**ML-KEM Private Key: PKCS#8**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the private key (Key Format Type: PKCS#8).
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
    - *registered*. Sent: Register (a private key of ML-KEM-768, PKCS#8); Get (the same); if it does not leave the server, Encapsulate with its public key and Decapsulate with it.
        - every configuration: server refuses Register: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): ML-KEM-768 Register: engine import supports KeyFormatType Raw (0x01) only, got 0x04
- <a id="check-7-ml-kem-public-key-x509"></a>**ML-KEM Public Key: X.509**
    - *generated by the server*. Sent: Create Key Pair (ML-KEM-768); Get the public key (Key Format Type: X.509).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested X509
    - *registered*. Sent: Register (a public key of ML-KEM-768, X.509); Get (the same).
        - every configuration: server refuses Register: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): ML-KEM-768 Register: engine import supports KeyFormatType Raw (0x01) only, got 0x05
- <a id="check-7-ml-dsa-private-key-seed-private-key"></a>**ML-DSA Private Key: Seed Private Key**
    - *generated by the server*. Sent: Create Key Pair (ML-DSA-65); Get the private key (Key Format Type: Seed Private Key).
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
    - *registered*. Sent: Register (a private key of ML-DSA-65, Seed Private Key); Get (the same); if it does not leave the server, Sign with it and Signature Verify with its public key.
        - every configuration: server refuses Register: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): ML-DSA-65 Register: engine import supports KeyFormatType Raw (0x01) only, got 0x18
- <a id="check-7-ml-dsa-private-key-pkcs8"></a>**ML-DSA Private Key: PKCS#8**
    - *generated by the server*. Sent: Create Key Pair (ML-DSA-65); Get the private key (Key Format Type: PKCS#8).
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
    - *registered*. Sent: Register (a private key of ML-DSA-65, PKCS#8); Get (the same); if it does not leave the server, Sign with it and Signature Verify with its public key.
        - every configuration: server refuses Register: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): ML-DSA-65 Register: engine import supports KeyFormatType Raw (0x01) only, got 0x04
- <a id="check-7-ml-dsa-public-key-x509"></a>**ML-DSA Public Key: X.509**
    - *generated by the server*. Sent: Create Key Pair (ML-DSA-65); Get the public key (Key Format Type: X.509).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested X509
    - *registered*. Sent: Register (a public key of ML-DSA-65, X.509); Get (the same).
        - every configuration: server refuses Register: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): ML-DSA-65 Register: engine import supports KeyFormatType Raw (0x01) only, got 0x05
- <a id="check-7-key-compression-type-ec-public-key-type-uncompressed"></a>**Key Compression Type: EC Public Key Type Uncompressed**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentEcPublicKey
- <a id="check-7-key-compression-type-ec-public-key-type-x962-compressed-prime"></a>**Key Compression Type: EC Public Key Type X9.62 Compressed Prime**
    - *Get asking for it*. Sent: Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime).
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored X509 material to requested TransparentEcPublicKey
### Algorithms: symmetric key generation (Create)

- <a id="check-8-aes-128"></a>**AES-128**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aes-192"></a>**AES-192**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 192); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aes-256"></a>**AES-256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, AES, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-aes-512-for-xts"></a>**AES-512 (for XTS)**
    - *Create and Get*. Sent: Create (Symmetric Key, AES, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Field: KMIP InvalidField (0x00000007): Create: bad arguments
- <a id="check-8-chacha20-256"></a>**ChaCha20-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create: "ChaCha20" is not a symmetric algorithm (use CreateKeyPair for asymmetric)
- <a id="check-8-chacha20-poly1305-256"></a>**ChaCha20-Poly1305-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ChaCha20Poly1305, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create: "ChaCha20-Poly1305" is not a symmetric algorithm (use CreateKeyPair for asymmetric)
- <a id="check-8-hmac-sha1"></a>**HMAC-SHA1**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA1, 160); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x7 for Cryptographic Algorithm
- <a id="check-8-hmac-sha224"></a>**HMAC-SHA224**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA224, 224); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x8 for Cryptographic Algorithm
- <a id="check-8-hmac-sha256"></a>**HMAC-SHA256**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-hmac-sha384"></a>**HMAC-SHA384**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA384, 384); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-hmac-sha512"></a>**HMAC-SHA512**
    - *Create and Get*: pass. Sent: Create (Symmetric Key, HMAC-SHA512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
- <a id="check-8-hmac-sha3-256"></a>**HMAC-SHA3-256**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-256, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create: "HMAC-SHA3-256" is not a symmetric algorithm (use CreateKeyPair for asymmetric)
- <a id="check-8-hmac-sha3-512"></a>**HMAC-SHA3-512**
    - *Create and Get*. Sent: Create (Symmetric Key, HMAC-SHA3-512, 512); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): Create: "HMAC-SHA3-512" is not a symmetric algorithm (use CreateKeyPair for asymmetric)
- <a id="check-8-3des-168"></a>**3DES-168**
    - *Create and Get*. Sent: Create (Symmetric Key, 3DES, 168); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x2 for Cryptographic Algorithm
- <a id="check-8-camellia-256"></a>**Camellia-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Camellia, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x11 for Cryptographic Algorithm
- <a id="check-8-aria-256"></a>**ARIA-256**
    - *Create and Get*. Sent: Create (Symmetric Key, ARIA, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x29 for Cryptographic Algorithm
- <a id="check-8-sm4-128"></a>**SM4-128**
    - *Create and Get*. Sent: Create (Symmetric Key, SM4, 128); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x2d for Cryptographic Algorithm
- <a id="check-8-twofish-256"></a>**Twofish-256**
    - *Create and Get*. Sent: Create (Symmetric Key, Twofish, 256); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x19 for Cryptographic Algorithm
- <a id="check-8-secret-data-create"></a>**Secret Data (Create)**
    - *Create and Get*. Sent: Create (Secret Data, Cryptographic Length 256); Get.
        - every configuration: server refuses Create: Missing Data: KMIP MissingData (0x00000006): no CryptographicAlgorithm in template and policy supplied no default
### Algorithms: key pairs (Create Key Pair)

- <a id="check-9-rsa-1024"></a>**RSA-1024**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 1024); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): RSA CryptographicLength 1024 out of supported range 2048..=4096
- <a id="check-9-rsa-2048"></a>**RSA-2048**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: wrong result: the public key came as 263 bytes, of no known algorithm
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-9-rsa-3072"></a>**RSA-3072**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 3072); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: wrong result: the public key came as 391 bytes, of no known algorithm
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-9-rsa-4096"></a>**RSA-4096**
    - *RSA*. Sent: Create Key Pair (Cryptographic Algorithm RSA, Cryptographic Length 4096); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: wrong result: the public key came as 519 bytes, of no known algorithm
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-9-ec-p-192"></a>**EC P-192**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 192, Recommended Curve P-192); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- <a id="check-9-ec-p-224"></a>**EC P-224**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 224, Recommended Curve P-224); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- <a id="check-9-ec-p-256"></a>**EC P-256**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
    - *ECDSA*. Sent: Create Key Pair (Cryptographic Algorithm ECDSA, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
    - *ECDH*. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve P-256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
        - noted: the standard way: server refuses Get: Key Value Not Present: KMIP KeyValueNotPresent (0x00000013): the engine did not release the key material of object urn:pqctoday:obj:\<id\>
    - *EC, the curve implied by the length*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- <a id="check-9-ec-p-384"></a>**EC P-384**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 384, Recommended Curve P-384); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- <a id="check-9-ec-p-521"></a>**EC P-521**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 521, Recommended Curve P-521); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- <a id="check-9-ec-secp256k1"></a>**EC secp256k1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve SECP256K1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- <a id="check-9-ec-brainpoolp256r1"></a>**EC brainpoolP256r1**
    - *EC*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve BRAINPOOLP256R1); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- <a id="check-9-x25519"></a>**X25519**
    - *ECDH with CURVE25519*: pass. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
    - *EC with CURVE25519*. Sent: Create Key Pair (Cryptographic Algorithm EC, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- <a id="check-9-x448"></a>**X448**
    - *ECDH with CURVE448*: pass. Sent: Create Key Pair (Cryptographic Algorithm ECDH, Cryptographic Length 448, Recommended Curve CURVE448); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-9-ed25519"></a>**Ed25519**
    - *Cryptographic Algorithm Ed25519*: pass. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
    - *Cryptographic Algorithm Ed25519 with CURVE25519*: pass. Sent: Create Key Pair (Cryptographic Algorithm Ed25519, Cryptographic Length 256, Recommended Curve CURVE25519); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-9-ed448"></a>**Ed448**
    - *Cryptographic Algorithm Ed448*: pass. Sent: Create Key Pair (Cryptographic Algorithm Ed448, Cryptographic Length 456); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-9-dsa-2048"></a>**DSA-2048**
    - *DSA*. Sent: Create Key Pair (Cryptographic Algorithm DSA, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "DSA"
- <a id="check-9-dh-2048"></a>**DH-2048**
    - *DH*. Sent: Create Key Pair (Cryptographic Algorithm DH, Cryptographic Length 2048); Get the public key (PKCS#8); Get Attributes (Link).
        - every configuration: server refuses Create Key Pair: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xd for Cryptographic Algorithm
- <a id="check-9-ml-kem-512"></a>**ML-KEM-512**
    - *by name*: pass. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-512); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
    - *by the KMIP 3.0 value, in this version's message*: pass. Sent: Create Key Pair (Cryptographic Algorithm 0x00000039); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-9-ml-kem-768"></a>**ML-KEM-768**
    - *by name*: pass. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-768); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
    - *by the KMIP 3.0 value, in this version's message*: pass. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003A); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-9-ml-kem-1024"></a>**ML-KEM-1024**
    - *by name*: pass. Sent: Create Key Pair (Cryptographic Algorithm ML-KEM-1024); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
    - *by the KMIP 3.0 value, in this version's message*: pass. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003B); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-9-ml-dsa-44"></a>**ML-DSA-44**
    - *by name*: pass. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-44); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
    - *by the KMIP 3.0 value, in this version's message*: pass. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003C); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-9-ml-dsa-65"></a>**ML-DSA-65**
    - *by name*: pass. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-65); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
    - *by the KMIP 3.0 value, in this version's message*: pass. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003D); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-9-ml-dsa-87"></a>**ML-DSA-87**
    - *by name*: pass. Sent: Create Key Pair (Cryptographic Algorithm ML-DSA-87); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
    - *by the KMIP 3.0 value, in this version's message*: pass. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003E); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-9-slh-dsa-sha2-128s"></a>**SLH-DSA-SHA2-128s**
    - *by name*: pass. Sent: Create Key Pair (Cryptographic Algorithm SLH-DSA-SHA2-128s); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
    - *by the KMIP 3.0 value, in this version's message*: pass. Sent: Create Key Pair (Cryptographic Algorithm 0x0000003F); Get the public key (PKCS#8); Get Attributes (Link).
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
### Algorithms and modes: Encrypt and Decrypt

- <a id="check-10-aes-gcm"></a>**AES-GCM**
    - *AES-128*: pass. Sent: Register (AES key of 128 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-192*: pass. Sent: Register (AES key of 192 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode GCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *AES-256, without Tag Length*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (AES, GCM, IV/Counter/Nonce, no Tag Length): it is refused, or the tag is the one OpenSSL computes.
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
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode CFB (0x04) is not supported
- <a id="check-10-aes-ofb"></a>**AES-OFB**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode OFB, IV/Counter/Nonce of 16 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-ccm"></a>**AES-CCM**
    - *AES-256*: pass. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode CCM, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-aes-xts"></a>**AES-XTS**
    - *a 512-bit key*. Sent: Register (AES key of 512 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode XTS (0x0b) is not supported
    - *a 256-bit key*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode XTS, IV/Counter/Nonce of 16 bytes, 48 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode XTS (0x0b) is not supported
- <a id="check-10-aes-key-wrap-rfc-3394-as-a-mode-of-encrypt"></a>**AES Key Wrap (RFC 3394) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode NISTKeyWrap, IV/Counter/Nonce of 0 bytes, 32 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode NISTKeyWrap (0x0d) is not supported
- <a id="check-10-aes-key-wrap-with-padding-rfc-5649-as-a-mode-of-encrypt"></a>**AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt**
    - *AES-256*. Sent: Register (AES key of 256 bits); Activate; Encrypt (Cryptographic Algorithm AES, Block Cipher Mode AESKeyWrapPadding, IV/Counter/Nonce of 0 bytes, 20 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): AES Encrypt/Decrypt: Block Cipher Mode AESKeyWrapPadding (0x0c) is not supported
- <a id="check-10-chacha20-poly1305"></a>**ChaCha20-Poly1305**
    - *a ChaCha20-Poly1305 key*: pass. Sent: Register (ChaCha20Poly1305 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305*. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20Poly1305, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: wrong result: no Authenticated Encryption Tag in the response
- <a id="check-10-chacha20"></a>**ChaCha20**
    - *a 12-byte nonce (RFC 8439)*: pass. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 12 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
    - *an 8-byte nonce (the original ChaCha20)*: pass. Sent: Register (ChaCha20 key of 256 bits); Activate; Encrypt (Cryptographic Algorithm ChaCha20, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
- <a id="check-10-3des-cbc"></a>**3DES-CBC**
    - *a 192-bit key, PKCS5*. Sent: Register (3DES key of 168 bits); Activate; Encrypt (Cryptographic Algorithm 3DES, Block Cipher Mode CBC, Padding Method PKCS5, IV/Counter/Nonce of 8 bytes, 45 bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext.
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x2 for Cryptographic Algorithm
- <a id="check-10-rsa-oaep"></a>**RSA-OAEP**
    - *Hashing Algorithm SHA-1*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): RSA-OAEP: Hashing Algorithm Sha1 is not supported (supported: SHA-256, SHA-384, SHA-512)
    - *Hashing Algorithm SHA-256*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-384*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *Hashing Algorithm SHA-512*: pass. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
    - *SHA-256, without Mask Generator Hashing Algorithm*: pass. Sent: The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256.
        - noted: without a Mask Generator Hashing Algorithm this server takes SHA-256
- <a id="check-10-rsa-pkcs1-v15"></a>**RSA PKCS#1 v1.5**
    - *Padding Method PKCS1 v1.5*. Sent: Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key.
        - every configuration: server refuses Encrypt: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): RSA Encrypt/Decrypt: Padding Method PKCS1 v1.5 (0x08) is not supported (engine implements RSAES-OAEP only)
### Algorithms: Sign and Signature Verify

- <a id="check-11-rsassa-pss-sha-256"></a>**RSASSA-PSS, SHA-256**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSA PKCS#1 v1.5 with SHA-256 signature
    - *without Mask Generator Hashing Algorithm*: pass. Sent: The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256.
        - noted: without a Mask Generator Hashing Algorithm this server takes SHA-256
- <a id="check-11-rsassa-pss-sha-384"></a>**RSASSA-PSS, SHA-384**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-rsassa-pss-sha-512"></a>**RSASSA-PSS, SHA-512**
    - *Padding Method PSS and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-rsa-pkcs1-v15-sha-1"></a>**RSA PKCS#1 v1.5, SHA-1**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): RSA Sign/Verify: Hashing Algorithm Sha1 is not supported (supported: SHA-256, SHA-384, SHA-512)
- <a id="check-11-rsa-pkcs1-v15-sha-256"></a>**RSA PKCS#1 v1.5, SHA-256**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-256 with RSA Encryption*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
- <a id="check-11-rsa-pkcs1-v15-sha-384"></a>**RSA PKCS#1 v1.5, SHA-384**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-384 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSA PKCS#1 v1.5 with SHA-256 signature
- <a id="check-11-rsa-pkcs1-v15-sha-512"></a>**RSA PKCS#1 v1.5, SHA-512**
    - *Padding Method PKCS1 v1.5 and Hashing Algorithm*: pass. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
    - *Digital Signature Algorithm SHA-512 with RSA Encryption*. Sent: Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: wrong result: OpenSSL does not accept the server's signature for these parameters; it is a valid RSA PKCS#1 v1.5 with SHA-256 signature
- <a id="check-11-ecdsa-p-256-sha-256"></a>**ECDSA P-256, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
    - *Digital Signature Algorithm ECDSA with SHA256*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
    - *no Cryptographic Parameters*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- <a id="check-11-ecdsa-p-384-sha-384"></a>**ECDSA P-384, SHA-384**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
    - *Digital Signature Algorithm ECDSA with SHA384*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- <a id="check-11-ecdsa-p-521-sha-512"></a>**ECDSA P-521, SHA-512**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
    - *Digital Signature Algorithm ECDSA with SHA512*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- <a id="check-11-ecdsa-secp256k1-sha-256"></a>**ECDSA secp256k1, SHA-256**
    - *Cryptographic Algorithm ECDSA and Hashing Algorithm*. Sent: Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data.
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- <a id="check-11-ed25519"></a>**Ed25519**
    - *a pair the server generates*: pass. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - noted: a signature of 64 bytes
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-11-ed448"></a>**Ed448**
    - *a pair the server generates*: pass. Sent: Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data).
        - noted: a signature of 114 bytes
        - noted: the server refuses the public key in X.509: read as it gives it, Raw
- <a id="check-11-digested-data-rsassa-pss-sha-256"></a>**Digested Data (RSASSA-PSS, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: wrong result: OpenSSL does not accept the signature as one of the message with that digest
- <a id="check-11-digested-data-rsa-pkcs1-v15-sha-256"></a>**Digested Data (RSA PKCS#1 v1.5, SHA-256)**
    - *the digest computed here*. Sent: Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: wrong result: OpenSSL does not accept the signature as one of the message with that digest
- <a id="check-11-digested-data-ecdsa-p-256-sha-256"></a>**Digested Data (ECDSA P-256, SHA-256)**
    - *the digest computed here*. Sent: Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data).
        - every configuration: server refuses Sign: Operation Not Supported: KMIP OperationNotSupported (0x00000005): algorithm Ec has no Sign mechanism
- <a id="check-11-ml-dsa-65"></a>**ML-DSA-65**
    - *by name*: pass. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - noted: a signature of 3309 bytes
    - *by the KMIP 3.0 value, in this version's message*: pass. Sent: Create Key Pair (ML-DSA-65); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - noted: a signature of 3309 bytes
    - *with a Context String*: pass. Sent: Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context String (valid), then with another.
- <a id="check-11-slh-dsa-sha2-128s"></a>**SLH-DSA-SHA2-128s**
    - *by name*: pass. Sent: Create Key Pair (SLH-DSA-SHA2-128s); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - noted: a signature of 7856 bytes
    - *by the KMIP 3.0 value, in this version's message*: pass. Sent: Create Key Pair (SLH-DSA-SHA2-128s); Activate; Sign with no Cryptographic Parameters; Signature Verify (valid, then other data).
        - noted: a signature of 7856 bytes
### Algorithms: MAC and MAC Verify

- <a id="check-12-hmac-md5"></a>**HMAC-MD5**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xc for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xc for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0xc for Cryptographic Algorithm
- <a id="check-12-hmac-sha1"></a>**HMAC-SHA1**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x7 for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x7 for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x7 for Cryptographic Algorithm
- <a id="check-12-hmac-sha224"></a>**HMAC-SHA224**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x8 for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x8 for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x8 for Cryptographic Algorithm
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
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x23 for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x23 for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x23 for Cryptographic Algorithm
- <a id="check-12-hmac-sha3-256"></a>**HMAC-SHA3-256**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- <a id="check-12-hmac-sha3-384"></a>**HMAC-SHA3-384**
    - *Cryptographic Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x25 for Cryptographic Algorithm
    - *no Cryptographic Parameters: the key's algorithm*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x25 for Cryptographic Algorithm
    - *Hashing Algorithm in the parameters*. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses Register: Invalid Message: KMIP InvalidMessage (0x00000004): unknown enumeration value 0x25 for Cryptographic Algorithm
- <a id="check-12-hmac-sha3-512"></a>**HMAC-SHA3-512**
    - *Cryptographic Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *no Cryptographic Parameters: the key's algorithm*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
    - *Hashing Algorithm in the parameters*: pass. Sent: Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data).
- <a id="check-12-aes-cmac"></a>**AES-CMAC**
    - *AES-128*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Operation Not Supported: KMIP OperationNotSupported (0x00000005): MAC algorithm Aes not supported (v0.1 = HmacSha256/384/512/HmacSha3-256/512)
    - *AES-192*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Operation Not Supported: KMIP OperationNotSupported (0x00000005): MAC algorithm Aes not supported (v0.1 = HmacSha256/384/512/HmacSha3-256/512)
    - *AES-256*. Sent: Register (AES key, MAC Generate \| MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data).
        - every configuration: server refuses MAC: Operation Not Supported: KMIP OperationNotSupported (0x00000005): MAC algorithm Aes not supported (v0.1 = HmacSha256/384/512/HmacSha3-256/512)
### Algorithms: Hash

- <a id="check-13-md5"></a>**MD5**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Hash algorithm Md5 not supported (v0.1 = SHA-256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512)
- <a id="check-13-sha-1"></a>**SHA-1**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Hash algorithm Sha1 not supported (v0.1 = SHA-256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512)
- <a id="check-13-sha-224"></a>**SHA-224**
    - *one request*. Sent: Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL.
        - every configuration: server refuses Hash: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Hash algorithm Sha224 not supported (v0.1 = SHA-256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512)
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
        - every configuration: server refuses Hash: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Hash algorithm Ripemd160 not supported (v0.1 = SHA-256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512)
### Algorithms: Derive Key

- <a id="check-14-pbkdf2-sha-1"></a>**PBKDF2, SHA-1**
    - *from Secret Data, 1000 iterations*. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): PBKDF2 PRF hash Sha1 not supported (SHA-256/384/512)
- <a id="check-14-pbkdf2-sha-256"></a>**PBKDF2, SHA-256**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- <a id="check-14-pbkdf2-sha-512"></a>**PBKDF2, SHA-512**
    - *from Secret Data, 1000 iterations*: pass. Sent: Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL.
- <a id="check-14-hkdf-sha-256"></a>**HKDF, SHA-256**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method Hkdf is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
- <a id="check-14-hkdf-sha-512"></a>**HKDF, SHA-512**
    - *with Salt and Derivation Data as info*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method Hkdf is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
- <a id="check-14-hash-sha-256"></a>**HASH, SHA-256**
    - *the hash of the base key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the first 16 bytes of SHA-256 of the key.
- <a id="check-14-hmac-sha-256"></a>**HMAC, SHA-256**
    - *HMAC of the Derivation Data under the base key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC.
- <a id="check-14-encrypt"></a>**ENCRYPT**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; compare with OpenSSL.
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method Encrypt is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
- <a id="check-14-nist-800-108-c"></a>**NIST 800-108-C**
    - *from an AES-256 key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same with other Derivation Data, which must give another key.
- <a id="check-14-nist-800-108-f"></a>**NIST 800-108-F**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method Nist800_108F is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
- <a id="check-14-nist-800-108-dpi"></a>**NIST 800-108-DPI**
    - *from an AES-256 key*: pass. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same with other Derivation Data, which must give another key.
- <a id="check-14-asymmetric-key"></a>**Asymmetric Key**
    - *key agreement between two X25519 pairs, from both sides*. Sent: Create Key Pair twice (ECDH, CURVE25519, Key Agreement \| Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare; the same from the first side with a third pair, which must give another key.
        - every configuration: server refuses Derive Key: Invalid Field: KMIP InvalidField (0x00000007): DeriveKey: additional base object urn:pqctoday:obj:\<id\> must be SecretData (implicit Derivation Data per §7.13); got PublicKey
        - noted: the standard way: server refuses Derive Key: Invalid Field: KMIP InvalidField (0x00000007): DeriveKey: additional base object urn:pqctoday:obj:\<id\> must be SecretData (implicit Derivation Data per §7.13); got PublicKey
- <a id="check-14-aws-signature-version-4"></a>**AWS Signature Version 4**
    - *from an AES-256 key*. Sent: Register (AES-256, Derive Key); Activate; Derive Key (the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data; AES-128); Get; the same with other Derivation Data, which must give another key.
        - every configuration: server refuses Derive Key: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Derivation Method AwsSigV4 is not supported (K20: PBKDF2 \| HASH \| HMAC \| NIST800-108-C \| NIST800-108-DPI)
### Algorithms: key wrapping (Get, Export, Register, Import)

- <a id="check-15-aes-key-wrap-rfc-3394"></a>**AES Key Wrap (RFC 3394)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: Key Wrapping Data says TTLV Encoding (it has no Encoding Option), and the key is wrapped with No Encoding
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: Key Wrapping Data says TTLV Encoding (it has no Encoding Option), and the key is wrapped with No Encoding
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: wrong result: the key block has no Key Wrapping Data: the key came unwrapped
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: wrong result: Get returned Symmetric Key with a Raw key block
- <a id="check-15-aes-key-wrap-with-padding-rfc-5649"></a>**AES Key Wrap with Padding (RFC 5649)**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: Key Wrapping Data says TTLV Encoding (it has no Encoding Option), and the key is wrapped with No Encoding
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: wrong result: Key Wrapping Data says TTLV Encoding (it has no Encoding Option), and the key is wrapped with No Encoding
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: wrong result: the key block has no Key Wrapping Data: the key came unwrapped
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: wrong result: Get returned Symmetric Key with a Raw key block
- <a id="check-15-aes-gcm"></a>**AES-GCM**
    - *Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Block Cipher Mode 0x9 not supported for wrapping (only NISTKeyWrap/AESKeyWrapPadding)
    - *Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL*. Sent: Register a wrapping key and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Export: Operation Not Supported: KMIP OperationNotSupported (0x00000005): Block Cipher Mode 0x9 not supported for wrapping (only NISTKeyWrap/AESKeyWrapPadding)
    - *Register a key wrapped with OpenSSL; Get it unwrapped and as registered*. Sent: Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered).
        - every configuration: server refuses Register: Unsupported Cryptographic Parameters: KMIP UnsupportedCryptographicParameters (0x0000003e): Block Cipher Mode 0x9 not supported for unwrapping (only NISTKeyWrap/AESKeyWrapPadding)
    - *Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)*. Sent: Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get.
        - every configuration: wrong result: Get returned Symmetric Key with a Raw key block
- <a id="check-15-rsa-oaep"></a>**RSA-OAEP**
    - *Get wrapped (SHA-256); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Invalid Field: KMIP InvalidField (0x00000007): Get:wrap: key type inconsistent with mechanism
    - *Get wrapped (SHA-1); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Invalid Field: KMIP InvalidField (0x00000007): Get:wrap: key type inconsistent with mechanism
    - *Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped*. Sent: Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped).
        - every configuration: server refuses Register: Invalid Field: KMIP InvalidField (0x00000007): Register:unwrap: key type inconsistent with mechanism
- <a id="check-15-rsa-pkcs1-v15"></a>**RSA PKCS#1 v1.5**
    - *Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL*. Sent: Register an RSA-2048 public key made here and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL.
        - every configuration: server refuses Get: Invalid Field: KMIP InvalidField (0x00000007): Get:wrap: key type inconsistent with mechanism
- <a id="check-15-wrapped-for-a-cloud-rsa-oaep-then-rfc-5649"></a>**Wrapped for a cloud (RSA-OAEP, then RFC 5649)**
    - *a private key, PKCS#8; unwrap with OpenSSL*. Sent: Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES Key Wrap with Padding); unwrap both with OpenSSL.
        - every configuration: server refuses Wrap for a cloud: Invalid Field: KMIP InvalidField (0x00000007): Get:wrap: key type inconsistent with mechanism
- <a id="check-15-encoding-option-ttlv-encoding"></a>**Encoding Option: TTLV Encoding**
    - *Get wrapped, Encoding Option TTLV Encoding*: pass. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV.
        - noted: the unwrapped data is a TTLV-encoded Key Value
    - *Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)*: pass. Sent: Register a wrapping key and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV.
        - noted: Encoding Option in the response: None
        - noted: the unwrapped data is a TTLV-encoded Key Value
- <a id="check-15-wrapping-method-macsign"></a>**Wrapping Method: MAC/sign**
    - *Get with a MAC over the key*. Sent: Register an HMAC-SHA256 key and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information, No Encoding); compare the key and the MAC with OpenSSL.
        - every configuration: server refuses Get: Invalid Message: KMIP InvalidMessage (0x00000004): missing required field: tag 0x420094 (Encryption Key Information / Unique Identifier)
### Attributes

- <a id="check-16-activation-date"></a>**Activation Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ActivationDate(4102444800)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ActivationDate(4102444800)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *set by the server: Activation Date after Create (AES-256); Activate*: pass. Sent: Create (AES-256); Activate; Get Attributes (Activation Date).
        - noted: the server's value: ActivationDate(1798388335)
    - *a date in the past at Create makes the key Active*: pass. Sent: Create (AES-256, Activation Date in the past); Get Attributes (State).
- <a id="check-16-alternative-name"></a>**Alternative Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-always-sensitive"></a>**Always Sensitive**
    - *set by the server: Always Sensitive after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Always Sensitive).
        - noted: the server's value: AlwaysSensitive(false)
    - *true for a key created sensitive*. Sent: Create (AES-256, Sensitive true); Get Attributes (Always Sensitive).
        - every configuration: wrong result: Get Attributes returns Some(AlwaysSensitive(false))
- <a id="check-16-application-specific-information"></a>**Application Specific Information**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "kmipkit-interop", data: Some("application data") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - noted: the object had the attribute: set with Modify Attribute
- <a id="check-16-archive-date"></a>**Archive Date**
    - *set by the server: Archive Date after Archive*. Sent: Create (AES-256); Archive; Get Attributes (Archive Date).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-certificate-attributes"></a>**Certificate Attributes**
    - *set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Subject CN).
        - noted: the server's value: CertificateSubjectCn("kmipkit-interop-attributes")
    - *set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Issuer CN).
        - noted: the server's value: CertificateIssuerCn("kmipkit-interop-attributes")
    - *set by the server: Certificate Subject CN after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Subject CN).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
- <a id="check-16-certificate-length"></a>**Certificate Length**
    - *set by the server: Certificate Length after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Length).
        - noted: the server's value: CertificateLength(810)
    - *set by the server: Certificate Length after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Length).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
- <a id="check-16-certificate-type"></a>**Certificate Type**
    - *set by the server: Certificate Type after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Certificate Type).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: Certificate Type after Register (Certificate, X.509, self-signed here)*: pass. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Certificate Type).
        - noted: the server's value: CertificateType(X509)
- <a id="check-16-certify-counter"></a>**Certify Counter**
    - *0 for a key never used*. Sent: Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the public key.
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- <a id="check-16-comment"></a>**Comment**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Comment("a comment by kmipkit-interop")); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Comment("a comment by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-compromise-date"></a>**Compromise Date**
    - *set by the server: Compromise Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*: pass. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Date).
        - noted: the server's value: CompromiseDate(1798388338)
- <a id="check-16-compromise-occurrence-date"></a>**Compromise Occurrence Date**
    - *set by the server: Compromise Occurrence Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Compromise Occurrence Date).
        - every configuration: wrong result: the attribute is CompromiseOccurrenceDate(1798388338)
        - noted: the server's value: CompromiseOccurrenceDate(1798388338)
- <a id="check-16-contact-information"></a>**Contact Information**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ContactInformation("kmipkit-interop@example.com")); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ContactInformation("kmipkit-interop@example.com")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-credential-link"></a>**Credential Link**
    - *set by the client when a user is created*. Sent: Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Credential Link).
        - every configuration: wrong result: Get Attributes does not return the link to the credential
- <a id="check-16-cryptographic-algorithm"></a>**Cryptographic Algorithm**
    - *set by the server: Cryptographic Algorithm after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Algorithm).
        - noted: the server's value: CryptographicAlgorithm(Aes)
- <a id="check-16-cryptographic-domain-parameters"></a>**Cryptographic Domain Parameters**
    - *set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Cryptographic Domain Parameters).
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- <a id="check-16-cryptographic-length"></a>**Cryptographic Length**
    - *set by the server: Cryptographic Length after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Cryptographic Length).
        - noted: the server's value: CryptographicLength(256)
- <a id="check-16-cryptographic-parameters"></a>**Cryptographic Parameters**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: None, counter_length: None, initial_counter_value: None, salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, input_key_material: None, internal: None, external_mu: None, random: None })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-cryptographic-usage-mask"></a>**Cryptographic Usage Mask**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute CryptographicUsageMask(CryptographicUsageMask(20))); Get Attributes (the attribute).
- <a id="check-16-deactivation-date"></a>**Deactivation Date**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute DeactivationDate(4102531200)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (DeactivationDate(4102531200)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy*. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Deactivation Date).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-deactivation-reason"></a>**Deactivation Reason**
    - *set by the server: the one Deactivate gave*. Sent: Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason).
        - every configuration: wrong result: Get Attributes does not return the Deactivation Reason that was given
- <a id="check-16-decrypt-counter"></a>**Decrypt Counter**
    - *0 for a key never used*. Sent: Create (AES-256); Get Attributes (Decrypt Counter).
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- <a id="check-16-description"></a>**Description**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Description("a description by kmipkit-interop")); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Description("a description by kmipkit-interop")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-destroy-date"></a>**Destroy Date**
    - *set by the server: Destroy Date after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (Destroy Date).
        - noted: the server's value: DestroyDate(1798388339)
- <a id="check-16-digest"></a>**Digest**
    - *set by the server: Digest after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Digest).
        - noted: the server's value: Digest(Digest { hashing_algorithm: Sha256, digest_value: Some([228, 171, 79, 203, 13, 156, 68, 161, 98, 243, 99, 165, 234, 123, 235, 62, 13, 90, 127, 125, 16, 225, 80, 244, 80, 74, 110, 73, 157, 173, 181, 176]), key_format_type: None })
- <a id="check-16-digest-of-the-key-material"></a>**Digest: of the Key Material**
    - *AES-256*: pass. Sent: Create; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
    - *RSA-2048, the private key*. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
        - noted: the standard way: server refuses Get: Not Extractable: KMIP NotExtractable (0x00000017): private key urn:pqctoday:obj:\<id\> material is held by the engine and is not extractable
    - *RSA-2048, the public key*. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: server refuses Get: Key Format Type Not Supported: KMIP KeyFormatTypeNotSupported (0x00000010): cannot convert stored Raw material to requested Pkcs1
    - *EC P-256, the private key*. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
    - *EC P-256, the public key*. Sent: Create Key Pair; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with OpenSSL.
        - every configuration: server refuses Create Key Pair: Invalid Attribute Value: KMIP InvalidAttributeValue (0x0000002d): unrecognised CryptographicAlgorithm "EC"
- <a id="check-16-digital-signature-algorithm"></a>**Digital Signature Algorithm**
    - *set by the server: Digital Signature Algorithm after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (Digital Signature Algorithm).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: Digital Signature Algorithm after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (Digital Signature Algorithm).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-encrypt-counter"></a>**Encrypt Counter**
    - *goes up with each Encrypt*. Sent: Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes (Encrypt Counter) before and after each: 0, 1, 2.
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- <a id="check-16-extractable"></a>**Extractable**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Extractable(false)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes returns [Extractable(true)]
    - *set by the server: Extractable after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Extractable).
        - noted: the server's value: Extractable(true)
    - *a key that is not extractable is not returned*. Sent: Create (AES-256, Extractable false); Create (AES-256); Get of the second, which must work; Get of the first, which must fail.
        - every configuration: wrong result: Get returns Symmetric Key with a Raw key block
- <a id="check-16-fresh"></a>**Fresh**
    - *set by the server: Fresh after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Fresh).
        - noted: the server's value: Fresh(true)
    - *false once the key has been returned*: pass. Sent: Create (AES-256); Get; Get Attributes (Fresh).
- <a id="check-16-group-link"></a>**Group Link**
    - *set by the client when a key is created*: pass. Sent: Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link).
- <a id="check-16-initial-date"></a>**Initial Date**
    - *set by the server: Initial Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Initial Date).
        - noted: the server's value: InitialDate(1798388339)
- <a id="check-16-key-format-type"></a>**Key Format Type**
    - *set by the server: Key Format Type after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Key Format Type).
        - noted: the server's value: KeyFormatType(Raw)
- <a id="check-16-key-value-location"></a>**Key Value Location**
    - *set by the server: Key Value Location after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Location).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-key-value-present"></a>**Key Value Present**
    - *set by the server: Key Value Present after Register (AES-256 key without its Key Value, with a Key Value Location)*. Sent: Register (AES-256 key without its Key Value, with a Key Value Location); Get Attributes (Key Value Present).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-last-change-date"></a>**Last Change Date**
    - *set by the server: Last Change Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Last Change Date).
        - noted: the server's value: LastChangeDate(1798388339)
- <a id="check-16-lease-time"></a>**Lease Time**
    - *set by the server: Lease Time after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Lease Time).
        - noted: the server's value: LeaseTime(3600)
- <a id="check-16-link"></a>**Link**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })); Get Attributes (the attribute).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
    - *set by the server: Link after Certify (of a public key the server holds)*. Sent: Certify (of a public key the server holds); Get Attributes (Link).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
    - *set by the server: Link after Create Key Pair (EC, P-256)*. Sent: Create Key Pair (EC, P-256); Get Attributes (Link).
        - every configuration: not in this version: Link does not exist in KMIP 3.0
- <a id="check-16-name"></a>**Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })); Get Attributes (the attribute).
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Non Unique Name Attribute: KMIP NonUniqueNameAttribute (0x00000035): Name "kmipkit-interop-named" already assigned to another managed object
- <a id="check-16-never-extractable"></a>**Never Extractable**
    - *set by the server: Never Extractable after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Never Extractable).
        - noted: the server's value: NeverExtractable(false)
    - *true for a key created not extractable*. Sent: Create (AES-256, Extractable false); Get Attributes (Never Extractable).
        - every configuration: wrong result: Get Attributes returns Some(NeverExtractable(false))
- <a id="check-16-nist-key-type"></a>**NIST Key Type**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute NistKeyType(SymmetricDataEncryptionKey)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-nist-security-category"></a>**NIST Security Category**
    - *3, for ML-DSA-65*. Sent: Create Key Pair (ML-DSA-65, NIST Security Category 3 for the private key); Get Attributes (NIST Security Category) of the private key.
        - every configuration: wrong result: Get Attributes returns None, not the category 3
- <a id="check-16-object-class"></a>**Object Class**
    - *User, for a key created without it*: pass. Sent: Create (AES-256); Get Attributes (Object Class).
- <a id="check-16-object-group"></a>**Object Group**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ObjectGroup("kmipkit-interop-group")); Get Attributes (the attribute).
        - every configuration: not in this version: Object Group does not exist in KMIP 3.0
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ObjectGroup("kmipkit-interop-group")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: not in this version: Object Group does not exist in KMIP 3.0
- <a id="check-16-object-type"></a>**Object Type**
    - *set by the server: Object Type after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Object Type).
        - noted: the server's value: ObjectType(SymmetricKey)
- <a id="check-16-opaque-data-type"></a>**Opaque Data Type**
    - *set by the server: Opaque Data Type after Register (Opaque Object)*. Sent: Register (Opaque Object); Get Attributes (Opaque Data Type).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-original-creation-date"></a>**Original Creation Date**
    - *set by the server: Original Creation Date after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Original Creation Date).
        - noted: the server's value: OriginalCreationDate(1798388339)
- <a id="check-16-pkcs12-friendly-name"></a>**PKCS#12 Friendly Name**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Pkcs12FriendlyName("kmipkit-interop-friendly")); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (Pkcs12FriendlyName("kmipkit-interop-friendly")), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-process-start-date"></a>**Process Start Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProcessStartDate(4102448400)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProcessStartDate(4102448400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-protect-stop-date"></a>**Protect Stop Date**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectStopDate(4102452000)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (ProtectStopDate(4102452000)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-protection-level"></a>**Protection Level**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionLevel(High)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionLevel(High)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: KMIP InvalidMessage (0x00000004): missing required field: tag 0x42013d (New Attribute)
- <a id="check-16-protection-period"></a>**Protection Period**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionPeriod(86400)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (ProtectionPeriod(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: KMIP InvalidMessage (0x00000004): missing required field: tag 0x42013d (New Attribute)
- <a id="check-16-protection-storage-mask"></a>**Protection Storage Mask**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute ProtectionStorageMask(ProtectionStorageMask(9))); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-quantum-safe"></a>**Quantum Safe**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute QuantumSafe(true)); Get Attributes (the attribute).
        - every configuration: server refuses Create: General Failure: KMIP GeneralFailure (0x00000100): QuantumSafe=true claimed for non-PQC algorithm Aes
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (QuantumSafe(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-random-number-generator"></a>**Random Number Generator**
    - *set by the server: Random Number Generator after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Random Number Generator).
        - noted: the server's value: RandomNumberGenerator(RngParameters { rng_algorithm: Unspecified, cryptographic_algorithm: None, cryptographic_length: None, hashing_algorithm: None, drbg_algorithm: None, recommended_curve: None, fips186_variation: None, prediction_resistance: None })
- <a id="check-16-revocation-reason"></a>**Revocation Reason**
    - *set by the server: Revocation Reason after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)*. Sent: Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (Revocation Reason).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-rotate-automatic"></a>**Rotate Automatic**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute RotateAutomatic(true)); Get Attributes (the attribute).
- <a id="check-16-rotate-date"></a>**Rotate Date**
    - *set by the server: Rotate Date after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Date).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-rotate-generation"></a>**Rotate Generation**
    - *set by the server: Rotate Generation after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Generation).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-rotate-interval"></a>**Rotate Interval**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute RotateInterval(86400)); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (RotateInterval(86400)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - noted: the object had the attribute: set with Modify Attribute
- <a id="check-16-rotate-latest"></a>**Rotate Latest**
    - *set by the server: Rotate Latest after Create (AES-256); Activate; Re-key*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *not true on the key that was replaced*. Sent: Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of each key.
        - every configuration: wrong result: Rotate Latest is not true on the replacement either
        - noted: the replaced key has no Rotate Latest
- <a id="check-16-rotate-name"></a>**Rotate Name**
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: UninterpretedTextString })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *written as a Text String, as KMIP 3.0 writes it*: pass. Sent: Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand.
- <a id="check-16-rotate-offset"></a>**Rotate Offset**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute RotateOffset(3600)); Get Attributes (the attribute).
        - every configuration: server refuses Create: Invalid Message: KMIP InvalidMessage (0x00000004): unexpected item type for tag 0x42016c (Rotate Offset): expected Integer
    - *set on an existing object and read back*. Sent: Create (AES-256); Add Attribute (RotateOffset(3600)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
        - every configuration: server refuses Add Attribute: Invalid Message: KMIP InvalidMessage (0x00000004): unexpected item type for tag 0x42016c (Rotate Offset): expected Integer
- <a id="check-16-sensitive"></a>**Sensitive**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute Sensitive(true)); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes returns [Sensitive(false)]
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Sensitive(true)), or Modify Attribute if the object has it already; Get Attributes (the attribute).
    - *set by the server: Sensitive after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Sensitive).
        - noted: the server's value: Sensitive(false)
    - *a sensitive key is not returned in the clear*. Sent: Create (AES-256, Sensitive true); Create (AES-256); Get of the second, which must work; Get of the first, which must fail.
        - every configuration: wrong result: Get returns Symmetric Key with a Raw key block
- <a id="check-16-short-unique-identifier"></a>**Short Unique Identifier**
    - *set by the server, as the library reads it*: pass. Sent: Create (AES-256); Get Attributes (Short Unique Identifier).
    - *set by the server, accepting a Text String where the standard has a Byte String*: pass. Sent: Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand.
        - noted: 8 bytes: "�g�SOޟ\|"
- <a id="check-16-sign-counter"></a>**Sign Counter**
    - *goes up with each Sign*. Sent: Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter) before and after: 0, 1.
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- <a id="check-16-signature-verify-counter"></a>**Signature Verify Counter**
    - *goes up with each Signature Verify*. Sent: Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once (Valid); Get Attributes (Signature Verify Counter) before and after: 0, 1.
        - every configuration: wrong result: Get Attributes does not return the attribute, which a key always has
- <a id="check-16-state"></a>**State**
    - *set by the server: State after Create (AES-256); Activate*: pass. Sent: Create (AES-256); Activate; Get Attributes (State).
        - noted: the server's value: State(Active)
    - *set by the server: State after Create (AES-256); Activate; Revoke; Destroy*: pass. Sent: Create (AES-256); Activate; Revoke; Destroy; Get Attributes (State).
        - noted: the server's value: State(Destroyed)
- <a id="check-16-unique-identifier"></a>**Unique Identifier**
    - *set by the server: Unique Identifier after Create (AES-256)*: pass. Sent: Create (AES-256); Get Attributes (Unique Identifier).
        - noted: the server's value: UniqueIdentifier(Id("urn:pqctoday:obj:\<id\>"))
- <a id="check-16-usage-limits"></a>**Usage Limits**
    - *set with Create and read back*. Sent: Create (AES-256, the attribute UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })); Get Attributes (the attribute).
        - every configuration: wrong result: Get Attributes does not return the attribute
    - *the count goes down with use*. Sent: Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) three times; Get Attributes (Usage Limits).
        - every configuration: wrong result: a key limited to two uses encrypted three times
        - noted: after three uses: None
- <a id="check-16-vendor-attribute"></a>**Vendor Attribute**
    - *a vendor attribute, set with Create and read back*: pass. Sent: Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name).
    - *set with Create and read back*: pass. Sent: Create (AES-256, the attribute Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })); Get Attributes (the attribute).
    - *set on an existing object and read back*: pass. Sent: Create (AES-256); Add Attribute (Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: "interop", attribute_value: Some(TextString("a vendor value")) })), or Modify Attribute if the object has it already; Get Attributes (the attribute).
- <a id="check-16-x509-certificate-identifier"></a>**X.509 Certificate Identifier**
    - *set by the server: X.509 Certificate Identifier after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Identifier).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Identifier).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-x509-certificate-issuer"></a>**X.509 Certificate Issuer**
    - *set by the server: X.509 Certificate Issuer after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Issuer).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Issuer).
        - every configuration: wrong result: Get Attributes does not return the attribute
- <a id="check-16-x509-certificate-subject"></a>**X.509 Certificate Subject**
    - *set by the server: X.509 Certificate Subject after Certify (a certificate the server issues)*. Sent: Certify (a certificate the server issues); Get Attributes (X.509 Certificate Subject).
        - every configuration: server refuses Certify a certificate request: Permission Denied: KMIP PermissionDenied (0x0000000c): Certify: server is not configured as a Certificate Authority (no --ca-key designated)
        - noted: Certify and Re-certify sign with a certificate authority of the server: a refusal can mean it has none, or this user may not use it
    - *set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here)*. Sent: Register (Certificate, X.509, self-signed here); Get Attributes (X.509 Certificate Subject).
        - every configuration: wrong result: Get Attributes does not return the attribute
### What each KMIP version defines

- <a id="check-17-query-operations-only-operations-of-the-version"></a>**Query Operations: only operations of the version**
    - *the answer in this version*: pass. Sent: Query (Query Operations).
        - noted: 62 operations listed
- <a id="check-17-query-objects-only-object-types-of-the-version"></a>**Query Objects: only object types of the version**
    - *the answer in this version*: pass. Sent: Query (Query Objects).
        - noted: 13 object types listed
- <a id="check-17-get-attributes-every-attribute-as-the-version-defines-it"></a>**Get Attributes: every attribute as the version defines it**
    - *all those of a symmetric key*: pass. Sent: Create (AES-256); Get Attributes with no Attribute Reference.
        - noted: 22 attributes read
- <a id="check-17-links-link-20-21-an-attribute-for-each-type-30"></a>**Links: Link (2.0, 2.1), an attribute for each type (3.0)**
    - *between the keys of a pair*: pass. Sent: Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other).
- <a id="check-17-groups-object-group-20-21-group-link-30"></a>**Groups: Object Group (2.0, 2.1), Group Link (3.0)**
    - *Locate finds the objects of a group*: pass. Sent: Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group).
- <a id="check-17-unique-identifier-a-name-reference-30"></a>**Unique Identifier: a Name Reference (3.0)**
    - *Get of an object by its Name*. Sent: Create (AES-256, Name); Get (Unique Identifier: a Name Reference).
        - every configuration: server refuses Get: Object Not Found: KMIP ObjectNotFound (0x00000037): UID "\<name\>" not found
        - noted: the standard way: server refuses Get: Object Not Found: KMIP ObjectNotFound (0x00000037): UID "\<name\>" not found
### Changing keys and algorithms: what the server does by itself

- <a id="check-18-re-key-the-name-moves-to-the-new-key"></a>**Re-key: the Name moves to the new key**
    - *an Active AES key with a Name*: pass. Sent: Create (with a Name); Activate; Re-key; Get Attributes (Name) of both.
        - noted: Names of the new key: ["\<name\>"]; of the old key: []
- <a id="check-18-re-key-the-old-key-still-decrypts"></a>**Re-key: the old key still decrypts**
    - *what it encrypted before*: pass. Sent: Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt with it.
        - noted: State of the old key after Re-key: Deactivated
- <a id="check-18-re-key-a-new-cryptographic-length"></a>**Re-key: a new Cryptographic Length**
    - *AES-128 to AES-256*: pass. Sent: Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the new key.
- <a id="check-18-locate-by-name-and-state-the-key-in-use-after-re-key"></a>**Locate by Name and State: the key in use after Re-key**
    - *Name and State Active*: pass. Sent: Create (with a Name); Activate; Re-key; Locate (Name, State Active).
- <a id="check-18-locate-by-rotate-name-and-rotate-latest"></a>**Locate by Rotate Name and Rotate Latest**
    - *after Re-key*. Sent: Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; Re-key; Locate (Rotate Name, Rotate Latest true).
        - every configuration: wrong result: Locate found []; the latest key is urn:pqctoday:obj:\<id\>
        - noted: the standard way: wrong result: Locate found []; the latest key is urn:pqctoday:obj:\<id\>
- <a id="check-18-batch-decrypt-with-ephemeral-then-encrypt-of-its-output"></a>**Batch: Decrypt with Ephemeral, then Encrypt of its output**
    - *from one AES key to another*. Sent: Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the output of the Decrypt) with another; Decrypt with that one.
        - every configuration: wrong result: the server returned the plaintext of the ephemeral Decrypt
- <a id="check-18-replacement-links-written-by-the-client"></a>**Replacement links written by the client**
    - *Replacement Object and Replaced Object*: pass. Sent: Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: Replaced Object) to the second; Get Attributes (Link).
- <a id="check-18-rotate-automatic-a-short-interval-rotates-the-key"></a>**Rotate Automatic: a short interval rotates the key**
    - *Rotate Interval of 3 seconds, 4 seconds later*. Sent: Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; Get Attributes (Link: Replacement Object, Rotate Generation) of it and of each replacement.
        - every configuration: wrong result: the key has no replacement 4 seconds later
        - noted: Rotate Generation of the key: None; its replacements: []
- <a id="check-18-quantum-safe-aes-128-for-13-years-is-refused-qs-m-2"></a>**Quantum Safe: AES-128 for 13 years is refused (QS-M-2)**
    - *Protection Level High, Protection Period 409968000 seconds, Quantum Safe true*: pass. Sent: Create (AES-128, Protection Level High, Protection Period 13 years), which must work; the same with Quantum Safe true: the test case QS-M-2 expects Operation Failed.
        - noted: refused: Some(GeneralFailure) Some("KMIP GeneralFailure (0x00000100): QuantumSafe=true claimed for non-PQC algorithm Aes")
- <a id="check-18-opaque-object-last-change-date-follows-a-change"></a>**Opaque Object: Last Change Date follows a change**
    - *a Name added*. Sent: Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add Attribute (Name); Get Attributes (Last Change Date).
        - every configuration: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
        - noted: Digest: present
        - noted: the standard way: server refuses Add Attribute: Attribute Single Valued: KMIP AttributeSingleValued (0x00000023): attribute "Name" already present on urn:pqctoday:obj:\<id\>
- <a id="check-18-protect-stop-date-past-it-encrypt-is-refused"></a>**Protect Stop Date: past it, Encrypt is refused**
    - *5 seconds after Create, 7 seconds later*. Sent: Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt.
        - every configuration: wrong result: the server encrypted after the Protect Stop Date
- <a id="check-18-set-constraints-a-create-outside-them-is-refused"></a>**Set Constraints: a Create outside them is refused**
    - *symmetric keys of 256 bits only*. Sent: Create (AES-128), which must work; Get Constraints; Set Constraints (Object Types: Symmetric Key; Attributes: Cryptographic Length 256); Create (AES-128); Create (AES-256); Set Constraints (those of before, none or else empty); Get Constraints.
        - every configuration: wrong result: the server created an AES-128 key under a constraint of 256 bits
- <a id="check-18-application-specific-information-two-instances-in-one-create"></a>**Application Specific Information: two instances in one Create**
    - *two namespaces*. Sent: Create (AES-256, two Application Specific Information); Get Attributes.
        - every configuration: wrong result: the key does not have both instances
        - noted: ["kmipkit-verify: the program's"]
- <a id="check-18-application-specific-information-1024-characters-of-application-data"></a>**Application Specific Information: 1024 characters of Application Data**
    - *a JSON text of 1024 characters*: pass. Sent: Create (AES-256, Application Specific Information); Get Attributes.
- <a id="check-18-application-specific-information-in-the-common-attributes-of-create-key-pair"></a>**Application Specific Information: in the common attributes of Create Key Pair**
    - *RSA-2048*. Sent: Create Key Pair (Application Specific Information in the common attributes); Get Attributes of both keys.
        - every configuration: wrong result: the private key does not have the Application Specific Information written
        - noted: the private key: []
- <a id="check-18-application-specific-information-kept-by-register"></a>**Application Specific Information: kept by Register**
    - *an AES-256 key*: pass. Sent: Register (Symmetric Key, Application Specific Information); Get Attributes.
        - noted: the key: ["kmipkit-agility: registered"]
- <a id="check-18-application-specific-information-re-key-gives-it-to-the-new-key"></a>**Application Specific Information: Re-key gives it to the new key**
    - *an Active AES key with one*: pass. Sent: Create (Application Specific Information); Activate; Re-key; Get Attributes of the new key.
        - noted: the new key: ["kmipkit-agility: rotated"]

<!-- End of the list of the report. -->
