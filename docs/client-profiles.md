# The KMIP client profiles

*KMIP Profiles* says what a conforming client is: a list of client profiles,
each with its clauses, in its chapter 6 (*Conformance*). This page goes
through that chapter for KMIP 2.0, 2.1 and 3.0 and says, clause by clause,
what the library does and which test shows it.

**It is the statement of this project, not a certificate.** Nobody but the
project has checked it, and OASIS certifies no product. Only what a test shows
is claimed. The clauses are quoted by the numbers they have in the three
documents, which are the same unless a row says otherwise.

The documents are *KMIP Profiles* 2.0 and 2.1, which are OASIS Standards, and
*KMIP Profiles* 3.0, **which is not a standard**: it is the Committee
Specification Draft 02, of 21 May 2026. The specification of KMIP 3.0 is a draft
too. A later one may change what is claimed for 3.0. [The table of the
documents](README.md#the-documents-that-define-kmip) has the rest.

## What is claimed

With the [TLS settings below](#the-tls-settings). **With the default settings
the library claims no profile**: it offers cipher suites that the profiles do
not list.

| Client profile | KMIP 2.0 | KMIP 2.1 | KMIP 3.0 | Mandatory test cases that pass | Shown by |
|---|---|---|---|---|---|
| Baseline Client | yes | yes | yes | `BL-M-*` | [`baseline`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| HTTPS Client | yes | yes | yes | `MSGENC-HTTPS-M-1` | [`https_json_and_xml`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| XML Client | yes | yes | yes | `MSGENC-XML-M-1` | [`https_json_and_xml`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| JSON Client | yes | yes | yes | `MSGENC-JSON-M-1` | [`https_json_and_xml`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Symmetric Key Lifecycle Client | yes | yes | yes | `SKLC-M-*` | [`symmetric_key_lifecycle`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Basic Symmetric Key Foundry Client | yes | yes | yes | `SKFF-M-1`, `SKFF-M-2`, `SKFF-M-3`, `SKFF-M-4` | [`symmetric_key_foundry`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Intermediate Symmetric Key Foundry Client | yes | yes | yes | `SKFF-M-5`, `SKFF-M-6`, `SKFF-M-7`, `SKFF-M-8` | [`symmetric_key_foundry`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Advanced Symmetric Key Foundry Client | yes | yes | yes | `SKFF-M-9`, `SKFF-M-10`, `SKFF-M-11`, `SKFF-M-12` | [`symmetric_key_foundry`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Asymmetric Key Lifecycle Client | yes | yes | yes | `AKLC-M-*` | [`asymmetric_key_lifecycle`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Basic Cryptographic Client | yes | yes | yes | `CS-BC-M-*` | [`basic_cryptographic`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Advanced Cryptographic Client | yes | yes | yes | `CS-AC-M-*` | [`advanced_cryptographic`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| RNG Cryptographic Client | yes | yes | yes | `CS-RNG-M-*` | [`rng_cryptographic`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Opaque Managed Object Store Client | yes | yes | yes | `OMOS-M-*` | [`opaque_managed_object_store`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Storage Array with Self-Encrypting Drives Client | yes | yes | yes | `SASED-M-*` | [`storage_array_with_self_encrypting_drives`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Tape Library Client | yes, [with the attributes of tapes](#tape-library-client) | yes, [with the attributes of tapes](#tape-library-client) | yes, [with the attributes of tapes](#tape-library-client) | `TL-M-*` | [`tape_library`](../crates/kmipkit-oasis-player/tests/client_profiles.rs), [`tape_library_attributes`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| AES XTS Client | yes | yes | yes | `AX-M-*` | [`aes_xts`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Quantum Safe Client | yes | yes | yes, with OpenSSL 3.5 or later | `QS-M-*` | [`quantum_safe_cases`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| PKCS#11 Client | [in part](#what-is-not-claimed) | [in part](#what-is-not-claimed) | [in part](#what-is-not-claimed) | none of `PKCS11-M-1` | [`every_case_is_read_or_is_listed_with_its_reason`](../crates/kmipkit-oasis-player/tests/replay.rs) |

*Yes* is a claim: the clauses of the profile are met, and **all** its mandatory test cases pass.
*In part* is none: [what is missing](#what-is-not-claimed). The table of the
[README](../README.md#the-kmip-profiles-it-covers) is made of this one by
`cargo xtask client-profiles`, which counts the cases.

The tests are of the Rust library. The other seven languages use that same
library through its C interface, with the same settings.

A program that uses the library can break a clause that the library keeps: by
other TLS settings, or by what it stores. The claim is of the library.

**Tape Library Client is claimed only for a program that gives the key of each
tape [the attributes that the library makes for it](tape.md)** when it creates
the key, and looks for the key by the ones to locate it. The library cannot do
it alone: only the program knows its tapes.

## The TLS settings

Each client profile asks for an *Authentication Suite*: the versions of TLS,
the cipher suites and who proves who they are. The settings that exist are
enough; there is no preset.

**Basic (3.1) and HTTPS (3.2), with TLS 1.3 only.** The simplest, and the one
that also works with a strict FIPS provider ([FIPS 140](fips.md#two-clauses-that-cannot-both-be-met)):

| Setting | Value |
|---|---|
| Oldest TLS | TLS 1.3 |
| Cipher suites of TLS 1.3 | `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` |
| Client certificate | yours |

**The same with TLS 1.2 too**, for a server without TLS 1.3. If a client
offers TLS 1.2, two suites with RSA key transport are mandatory. They have no
forward secrecy, and they need a server with an RSA certificate:

| Setting | Value |
|---|---|
| Oldest TLS | TLS 1.2, the default |
| Cipher suites of TLS 1.3 | `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` |
| Cipher suites of TLS 1.2 | `AES256-SHA256:AES128-SHA256` |
| Client certificate | yours |

The profiles allow other suites of TLS 1.2 beside those two. `ECDHE` with RSA
certificates and `AES-GCM`, which most servers prefer, is not one of them.

**Quantum Safe (3.3), of KMIP 3.0 only.** It needs OpenSSL 3.5 or later, and
meets the Basic suite too:

| Setting | Value |
|---|---|
| Oldest TLS | TLS 1.3 |
| Cipher suites of TLS 1.3 | `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` |
| Key exchange groups | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024` |
| Client certificate | yours |

In Rust:

```rust
use kmipkit::Client;
use kmipkit::transport::tls::{TlsConfig, TlsVersion};

let tls = TlsConfig::new()
    .ca_file("ca.pem")
    .identity_files("client.pem", "client-key.pem")
    .minimum_version(TlsVersion::Tls13)
    .cipher_suites("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
let client = Client::builder("kms.example.com").tls(tls).connect()?;
```

With [OpenSSL's FIPS provider](fips.md), which has no ChaCha20, give only the first suite: one
that OpenSSL does not have is refused.

### Their names in each language

| Language | Oldest TLS | Suites of TLS 1.3 | Suites of TLS 1.2 | Groups | Signature algorithms |
|---|---|---|---|---|---|
| [Rust](rust/settings.md) | `minimum_version` | `cipher_suites` | `cipher_list` | `groups` | `signature_algorithms` |
| [C](c/connecting.md) | `minimum_tls_version` | `cipher_suites` | `cipher_list` | `groups` | `signature_algorithms` |
| [Java](java/settings.md) | `minimumTlsVersion` | `cipherSuites` | `cipherList` | `groups` | `signatureAlgorithms` |
| [C#](csharp/settings.md) | `MinimumTlsVersion` | `CipherSuites` | `CipherList` | `Groups` | `SignatureAlgorithms` |
| [C++](cpp/settings.md) | `minimum_tls_version` | `cipher_suites` | `cipher_list` | `groups` | `signature_algorithms` |
| [Python](python/settings.md) | `minimum_tls_version` | `cipher_suites` | `cipher_list` | `groups` | `signature_algorithms` |
| [Go](go/settings.md) | `MinimumTLSVersion` | `CipherSuites` | `CipherList` | `Groups` | `SignatureAlgorithms` |
| [Node.js](node/settings.md) | `minimumTlsVersion` | `cipherSuites` | `cipherList` | `groups` | `signatureAlgorithms` |

After connecting, the TLS details of the client say the version, the suite
and the group that were agreed on.

## The authentication suites

| Clause | What it asks of a client | What the library does | Shown by |
|---|---|---|---|
| 3.1.1 | SHOULD support TLS 1.3, MAY support TLS 1.2 | Both. | [`only_what_the_suites_list_is_offered`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 3.1.1 | SHALL NOT support TLS 1.1, TLS 1.0 or SSL | No setting allows them. | [`tls_older_than_1_2_is_refused`](../crates/kmipkit/tests/tls.rs) |
| 3.1.2 | TLS 1.3: at least one of its two suites | Both, with the settings above. With the FIPS provider, only AES-256-GCM. | [`only_what_the_suites_list_is_offered`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 3.1.2 | TLS 1.2, if supported: the two suites with RSA | Both, with the settings above. | [`the_basic_suite_with_tls_1_2`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 3.1.2 | SHALL NOT support any other suite | **Only with the settings above.** The test reads the first message of the handshake. By default the client offers others, such as `TLS_AES_128_GCM_SHA256`. | [`only_what_the_suites_list_is_offered`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 3.1.3 | The client proves who it is with its certificate. In KMIP 3.0, a client of a server that asks for no certificate SHALL send credentials | It presents the certificate it is given, and sends the credentials it is given with every request. To give them is for the program. | [`the_server_can_require_a_client_certificate`](../crates/kmipkit/tests/tls.rs), [`credentials_go_with_requests_but_not_with_negotiation`](../crates/kmipkit/tests/client.rs) |
| 3.2.1 to 3.2.3 | HTTPS: as 3.1.1 to 3.1.3 | The same TLS and the same settings. | [`https_json_and_xml`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 3.2.4 | HTTPS: the port can be configured | It is a setting. | [`create_get_destroy_over_https_in_every_encoding`](../crates/kmipkit/tests/https.rs) |
| 3.3.1, KMIP 3.0 | TLS 1.3, and nothing older | With the settings above. | [`only_what_the_suites_list_is_offered`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 3.3.2, KMIP 3.0 | At least one of the two suites, and no other | With the settings above. | [`only_what_the_suites_list_is_offered`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 3.3.3, KMIP 3.0 | At least one of the three hybrid groups, and no other | With the settings above: the three are offered. The test agrees on `X25519MLKEM768`. | [`only_what_the_suites_list_is_offered`](../crates/kmipkit-oasis-player/tests/client_profiles.rs), [`quantum_safe_cases`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 3.3.4, KMIP 3.0 | As 3.1.3 | As 3.1.3. | the tests of 3.1.3 |

## Baseline Client

Clause 6.1, *Baseline Client Basic Profile Conformance*:

| Clause | What it asks | What the library does | Shown by |
|---|---|---|---|
| 10:1 | Support the KMIP specification | Its chapter on conformance asks a client to meet one client profile: this one. | the rows below |
| 10:2 | The Basic Authentication Suite | [Above](#the-authentication-suites). | the tests of 3.1 |
| 10:3 | The conditions of 5.1.1 | The next table. | the next table |
| 10:4 | One or more of the mandatory test cases | All of them: `BL-M-*`, 13 in KMIP 2.0 and in 2.1, and 21 in 3.0. | [`baseline`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |

Section 5.1.1, *Baseline Client*:

| Clause | What it asks | Shown by |
|---|---|---|
| 17:1 | The conformance clause of the specification | as 10:1 |
| 17:2 | *Attributes* | [`oasis_attributes`](../crates/kmipkit/tests/oasis_attributes.rs) |
| 17:3 | The attributes *Activation Date*, *Deactivation Date*, *Digest*, *Initial Date*, *Last Change Date*, *Object Type*, *State*, *Unique Identifier* | [`oasis_attributes`](../crates/kmipkit/tests/oasis_attributes.rs): the test cases of each version have the eight |
| 17:4 | *Get*, *Get Attributes*, *Locate* | [`baseline`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 17:4 | *Query* | [`https_json_and_xml`](../crates/kmipkit-oasis-player/tests/client_profiles.rs), [`storage_array_with_self_encrypting_drives`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 17:5 | *Asynchronous Indicator* | [`the_asynchronous_indicator_goes_in_the_header_and_pending_is_reported`](../crates/kmipkit/tests/batch.rs) |
| 17:5 | *Batch Item*, *Operation*, *Protocol Version*, *Result Status*, *Result Reason*; in 2.x *Batch Count* | [`baseline`](../crates/kmipkit-oasis-player/tests/client_profiles.rs), [`a_batch_travels_in_one_message_and_each_request_has_its_answer`](../crates/kmipkit/tests/batch.rs) |
| 17:5 | *Batch Error Continuation Option* | [`a_failed_request_stops_the_batch_unless_told_to_continue`](../crates/kmipkit/tests/batch.rs), [`aes_xts`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) (*Undo*) |
| 17:5, KMIP 2.x | *Batch Order Option* | [`a_batch_in_any_order_says_so_where_kmip_can`](../crates/kmipkit/tests/vendor_operations.rs): false is written, and true, which is what its absence means, is left out |
| 17:5, KMIP 2.x | *Unique Batch Item ID* | [`an_answer_without_its_identifier_is_not_taken_for_one_of_several`](../crates/kmipkit/tests/batch.rs) |
| 17:5 | *Maximum Response Size*, *Server Correlation Value*, *Time Stamp* | [`the_fields_of_a_call_and_of_a_batch_are_in_their_header`](../crates/kmipkit/tests/vendor_operations.rs) |
| 17:5 | *Message Extension* | [`a_critical_extension_of_a_response_rejects_it`](../crates/kmipkit/tests/batch.rs) |
| 17:6 | *Authentication* | [`credentials_go_with_requests_but_not_with_negotiation`](../crates/kmipkit/tests/client.rs) |
| 17:6 | *Transport* | [`create_get_destroy_over_tls`](../crates/kmipkit/tests/tls.rs) |
| 17:6 | *TTLV* | [`oasis_vectors`](../crates/kmipkit/tests/oasis_vectors.rs) |
| 17:7, 17:8 | MAY support more | nothing to show |

## HTTPS, XML and JSON

| Clause | What it asks | What the library does | Shown by |
|---|---|---|---|
| 32:1, 32:5 | HTTPS Client: the specification and the Baseline Client | [Above](#baseline-client). | the tests of the Baseline Client |
| 32:2 | The HTTPS Authentication Suite | [Above](#the-authentication-suites). | the tests of 3.2 |
| 32:3: 25:1, 25:2 | HTTP/1.0 or HTTP/1.1 over TLS, with `POST` | HTTP/1.1 with `POST`. | [`create_get_destroy_over_https_in_every_encoding`](../crates/kmipkit/tests/https.rs): its server refuses anything else |
| 25:3, 25:4 | The path `/kmip`, and one the user can configure | `/kmip` by default, and a setting. | [`an_http_refusal_is_a_transport_error`](../crates/kmipkit/tests/https.rs) |
| 25:5 to 25:7 | The *Content-Type* of TTLV, XML and JSON | The three. | [`create_get_destroy_over_https_in_every_encoding`](../crates/kmipkit/tests/https.rs) |
| 25:8 to 25:10 | *Content-Length*, *Cache-Control: no-cache*, the message in the body | The three. | [`create_get_destroy_over_https_in_every_encoding`](../crates/kmipkit/tests/https.rs) |
| 25, last | A client that answers requests of the server behaves as an HTTPS server | The listener for them can speak HTTPS. | [`a_server_connects_to_the_listener_over_tls_and_https`](../crates/kmipkit/tests/s2c.rs) |
| 32:4 | **All** the mandatory test cases | `MSGENC-HTTPS-M-1`, the only one. | [`https_json_and_xml`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 115:1, 115:2, 115:5 | XML Client: the specification, the Basic Authentication Suite and the Baseline Client | [Above](#baseline-client). | the tests of the Baseline Client |
| 115:3: 105:2 | The XML encoding of 5.4.1 | It reads and writes the messages of the 609 test cases, with [the deviations listed](testing.md#known-deviations). | [`oasis_vectors`](../crates/kmipkit/tests/oasis_vectors.rs) |
| 115:4 | One or more of the mandatory test cases | `MSGENC-XML-M-1`, the only one, in XML, over HTTPS and straight over TLS. | [`https_json_and_xml`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 117:1, 117:2, 117:5 | JSON Client: as the XML Client | [Above](#baseline-client). | the tests of the Baseline Client |
| 117:3: 113:2 | The JSON encoding of 5.5.1 | The same messages go to JSON and back without a change. | [`oasis_vectors`](../crates/kmipkit/tests/oasis_vectors.rs) |
| 117:4 | One or more of the mandatory test cases | `MSGENC-JSON-M-1`, the only one, in JSON, over HTTPS and straight over TLS. | [`https_json_and_xml`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |

## The other profiles

The conformance clause of each has the same five points: the specification,
the Basic Authentication Suite, the conditions of the profile, one or more of
its mandatory test cases, and the Baseline Client. The first, the second and
the fifth are [above](#baseline-client). The conditions of the profile are to
be a Baseline Client and what the table says. The library does **all** the
mandatory test cases of each, in the three versions.

| Client profile | Conditions of its own | Mandatory test cases | Shown by |
|---|---|---|---|
| Symmetric Key Lifecycle (107) | none (111) | `SKLC-M-*` | [`symmetric_key_lifecycle`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Basic Symmetric Key Foundry (81) | none (71) | `SKFF-M-1`, `SKFF-M-2`, `SKFF-M-3`, `SKFF-M-4` | [`symmetric_key_foundry`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Intermediate Symmetric Key Foundry (82) | none (73) | `SKFF-M-5`, `SKFF-M-6`, `SKFF-M-7`, `SKFF-M-8` | [`symmetric_key_foundry`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Advanced Symmetric Key Foundry (83) | none (74) | `SKFF-M-9`, `SKFF-M-10`, `SKFF-M-11`, `SKFF-M-12` | [`symmetric_key_foundry`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Asymmetric Key Lifecycle (40) | none (35) | `AKLC-M-*` | [`asymmetric_key_lifecycle`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Basic Cryptographic (47) | *Encrypt* or *Decrypt* (41:2): both | `CS-BC-M-*` | [`basic_cryptographic`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Advanced Cryptographic (48) | One of nine operations (42:2): the cases use *Encrypt*, *Decrypt*, *Hash*, *MAC*, *MAC Verify*, *Sign* and *Signature Verify* | `CS-AC-M-*` | [`advanced_cryptographic`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| RNG Cryptographic (54) | *RNG Retrieve* or *RNG Seed* (43:2): the case uses the first | `CS-RNG-M-1` | [`rng_cryptographic`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Opaque Managed Object Store (58) | none (53) | `OMOS-M-1` | [`opaque_managed_object_store`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Storage Array with Self-Encrypting Drives (68) | SHOULD NOT repeat in an attribute of a vendor what a standard one says (60:2): the library adds none by itself | `SASED-M-*` | [`storage_array_with_self_encrypting_drives`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Tape Library (103) | [Below](#tape-library-client): what the key of each tape has (85) | `TL-M-1`, `TL-M-2`, `TL-M-3` | [`tape_library`](../crates/kmipkit-oasis-player/tests/client_profiles.rs), [`tape_library_attributes`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| AES XTS (135) | none (128) | `AX-M-1`, `AX-M-2` | [`aes_xts`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| Quantum Safe (149) | TLS 1.3 (138:2). In KMIP 3.0 the Quantum Safe Authentication Suite takes the place of the Basic one (149:2) | `QS-M-1`, `QS-M-2` | [`quantum_safe_cases`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |

### Tape Library Client

Its clause of conformance, 103, has the five points and two more: the
conditions of 5.12.2 (103:4) and those of 5.12.3 (103:5), beside those of 5.12.4
(103:3). What they ask that a Baseline Client does not do:

| Clause | What it asks | What the library does | Shown by |
|---|---|---|---|
| 85:5, 85:6 | The attribute *Alternative Name*, with the type *Uninterpreted Text String* | It has both. | [`tape_library`](../crates/kmipkit-oasis-player/tests/client_profiles.rs) |
| 85:7, 5.12.3 | The barcode of the tape in an *Alternative Name*, from the first use of the key to encrypt, normally when it is created | It makes the attribute, **which the program adds to the *Create* or the *Register***: [the keys of tapes](tape.md). | [`tape_library_attributes`](../crates/kmipkit-oasis-player/tests/client_profiles.rs): it is the one of the *Create* of `TL-M-2` |
| 5.12.3 | SHALL NOT locate the key by the *Alternative Name* | The attributes to locate a key do not have it. | [`tape_library_attributes`](../crates/kmipkit-oasis-player/tests/client_profiles.rs): they are the ones of the *Locate* of `TL-M-3`, but for its *Object Type* |
| 85:2, 5.12.2 | SHOULD support *Application Specific Information* with the *Application Data* made from the KAD of the tape | It makes it, with the algorithm, the five namespaces and the limits of the profile. | [`tape_library_attributes`](../crates/kmipkit-oasis-player/tests/client_profiles.rs), [`common_tape_key_attributes`](../crates/kmipkit/tests/common_cases.rs), [`common_tape_key_refused`](../crates/kmipkit/tests/common_cases.rs) |
| 5.12.2 | Each identifier is unique in its namespace | **For the program**, which chooses the KAD. | nothing to show |
| 85:3, 85:4 | SHOULD NOT repeat in an attribute of a vendor what a standard one says; MAY have `x-Barcode` | It adds none. | [`common_tape_key_attributes`](../crates/kmipkit/tests/common_cases.rs) |

The last two tests are [common tests](testing.md#the-common-tests): the other
seven languages have the same, with the same data.

## What is not claimed

- **PKCS#11 Client.** Its only case, `PKCS11-M-1`, names the functions of
  PKCS#11 in words that KMIP does not define, and the library
  [does not read them](testing.md#known-deviations)
  ([`every_case_is_read_or_is_listed_with_its_reason`](../crates/kmipkit-oasis-player/tests/replay.rs)).
  The *PKCS#11* operation exists, but no case shows it.
- **Any server profile.** The library is a client.
- **The optional test cases** (`SKLC-O-1`, `AKLC-O-1`): no clause asks a
  client for them.
- **That a server passes.** The tests use a double that answers what the case
  says. What real servers do with the cases is in
  [the OASIS case player](oasis-player.md).
- **Anything about FIPS 140.** The Foundry profiles have it in their name; it
  is about the algorithms of the keys, not about a validated module
  ([FIPS 140](fips.md)).

## How a client says its profiles

The standard has one place: the answer to a *Query* that **the server** sends
to the client, with the function *Query Profiles*. The client answers with
*Profile Information*, once for each profile. *Profile Name* has a value for
each client profile, such as *Baseline Client*.

A client has no place to say it in a request of its own: the *Profile
Information* that a client receives says the profiles of the server.

By itself the library says none, because it depends on the settings and on
the program. A program says them in its answer to that *Query*, in the eight
languages: [Rust](rust/operations/server/query.md),
[C](c/operations/server/query.md), [Java](java/operations/server/query.md),
[C#](csharp/operations/server/query.md),
[C++](cpp/operations/server/query.md),
[Python](python/operations/server/query.md),
[Go](go/operations/server/query.md) and
[Node.js](node/operations/server/query.md). In Rust, shown by
[`a_client_says_its_profiles_when_the_server_asks`](../crates/kmipkit-oasis-player/tests/client_profiles.rs):

```rust
use kmipkit::Version;
use kmipkit::protocol::operations::{ProfileInformation, QueryRequest, QueryResponse};
use kmipkit::s2c::default_query;
use kmipkit::spec::{ProfileName, QueryFunction};

/// For the `on_query` of the handler.
fn with_profiles(query: &QueryRequest, version: Version) -> QueryResponse {
    let mut answer = default_query(query, version);
    if query.query_functions.contains(&QueryFunction::QueryProfiles.into()) {
        answer.profile_information = vec![ProfileInformation {
            profile_name: ProfileName::BaselineClient.into(),
            profile_version: None,
            server_uri: None,
            server_port: None,
        }];
    }
    answer
}
```

## How it is tested

`crates/kmipkit-oasis-player/tests/client_profiles.rs` takes each request of
each mandatory case, reads it into the typed request of its operation and
sends it with the client, over TLS with the settings above. The message the
client writes must be the one of the case. Two things may differ: the value
of *Unique Batch Item ID*, which section 4.1.2 leaves to the client, and a
*Batch Order Option* of true, which the client leaves out. The other end
answers what the case says, and the client must read that answer.

`cargo xtask check` fails if this page names a test or a test case that does
not exist, or if the table of the README is not the one of this page.
