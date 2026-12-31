# TLS settings for lists of algorithms

Some buyers and auditors name a list of algorithms: CNSA 2.0 of the NSA, the *Agreed Cryptographic
Mechanisms* of the European ECCG, TR-02102 of the BSI, the guides of ANSSI. This page gives,
for each, the settings of the connection to the KMS, and a test connects with them.

> **None of these lists certifies a library, and a connection with these settings is not a
> certificate.** They say what TLS agrees on. The keys, the certificates, the KMS and the
> rest of the system are for whoever runs it. For FIPS 140 see [its page](fips.md); for the
> keys in the KMS, the [policies for standards](agility/packs.md).

**They do not agree with each other.** CNSA 2.0 wants ML-KEM alone, and the three European ones
want it together with a classical curve. No setting serves both, so the library has no preset.

## The settings

All with **TLS 1.3 as the oldest TLS**. The names of the five settings in each of the eight languages are
in [one table](client-profiles.md#their-names-in-each-language).

| List | Cipher suites of TLS 1.3 | Key exchange groups | Signature algorithms, and certificates of both sides |
|---|---|---|---|
| CNSA 2.0 | `TLS_AES_256_GCM_SHA384` | `MLKEM1024` | `mldsa87` |
| ECCG ACM 3.0, what it recommends | `TLS_AES_256_GCM_SHA384` | `SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768` | `ecdsa_secp384r1_sha384` |
| BSI TR-02102-2, 2026-01 | `TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256` | `SecP384r1MLKEM1024:secp384r1:secp521r1` | `ecdsa_secp384r1_sha384` |
| ANSSI | `TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256` | `SecP384r1MLKEM1024:SecP256r1MLKEM768` | `ecdsa_secp384r1_sha384` |

**Every group with `MLKEM` in its name, and `mldsa87`, need OpenSSL 3.5 or later**, and a KMS whose TLS has them. With
an older OpenSSL, connecting is an error of the kind `Configuration`.

- **One for the three European ones**: the suite `TLS_AES_256_GCM_SHA384` and the group `SecP384r1MLKEM1024`.
- **Without OpenSSL 3.5**: the groups `secp384r1:secp521r1`. The three European ones still take them, BSI
  until the end of 2031, and none counts them as safe from a quantum computer. CNSA 2.0 has nothing
  for that case.

In Rust, for the three European ones:

```rust
use kmipkit::Client;
use kmipkit::transport::tls::{TlsConfig, TlsVersion};

let tls = TlsConfig::new()
    .ca_file("ca.pem")
    .identity_files("client.pem", "client-key.pem")
    .minimum_version(TlsVersion::Tls13)
    .cipher_suites("TLS_AES_256_GCM_SHA384")
    .groups("SecP384r1MLKEM1024")
    .signature_algorithms("ecdsa_secp384r1_sha384");
let client = Client::builder("kms.example.com").tls(tls).connect()?;
println!("{:?}", client.tls_details()); // the version, the suite and the group agreed on
```

### Without code

The programs around the library have these settings and `crl_file` too, from 1.5.0 on:

| Where | How they are written |
|---|---|
| [Command line](cli.md#the-connection), [PKCS#11 module](pkcs11.md#configure) | `minimum-tls-version`, `cipher-suites`, `cipher-list`, `groups`, `signature-algorithms`, `crl-file` in the configuration file; flags and variables of the command line too |
| [Probe](probe.md#options) | `--minimum-tls-version` and the rest, as the command line |
| [Kubernetes](kubernetes.md#connect) | `minimumTlsVersion`, `cipherSuites`, `cipherList`, `groups`, `signatureAlgorithms`; the lists themselves in `crl`, or in `ca.crl` of the Secret |
| [Terraform](terraform.md#use-it) | `minimum_tls_version`, `cipher_suites`, `cipher_list`, `groups`, `signature_algorithms`, `crl_file` |
| [Spring Boot](java/spring-boot.md#every-setting) | `kmipkit.minimum-tls-version` and the rest, as the command line |
| [ASP.NET Core](csharp/aspnetcore.md#every-setting) | `KmipKit:MinimumTlsVersion`, `CipherSuites`, `CipherList`, `Groups`, `SignatureAlgorithms`, `CrlFile` |

For the three European lists, in the configuration file of the command line:

```yaml
servers:
  kms:
    host: kms.example.com
    ca: /etc/kmipkit/ca.pem
    minimum-tls-version: 1.3
    cipher-suites: TLS_AES_256_GCM_SHA384
    groups: SecP384r1MLKEM1024
    signature-algorithms: ecdsa_secp384r1_sha384
```

`kmipkit config check` then says what TLS agreed on.

### Why these

- **CNSA 2.0.** The NSA's own [profile for TLS](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-07.html),
  still a draft: TLS 1.3, that one suite, that one group, ML-DSA-87.
- **ACM 3.0**, section 6.1. The suite and the three groups are its "recommended" ones. It also agrees to
  `TLS_AES_128_GCM_SHA256`, `TLS_AES_128_CCM_SHA256`, and to classical curves alone. ChaCha20 is not in its
  list for TLS. ML-KEM alone is excluded (note 62), and ML-DSA alone is advised against (note 52), so the
  certificates are classical.
- **BSI.** The edition 2026-01 recommends the two suites and the classical curves, and **does not
  recommend a hybrid yet**: it says it will recommend `SecP384r1MLKEM1024` and
  `SecP256r1MLKEM768` when their RFC exists. [RFC 10024](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
  is of August 2026, later than the edition. The curves of 256 bits are left out because the BSI's
  [page of the guideline](https://www.bsi.bund.de/dok/TR-02102-en) now advises at least 384 bits. The next edition
  is due in early 2027.
- **ANSSI.** No document of theirs that was read names the groups. The note on TLS 1.3 asks for hybrids, and the guide of
  mechanisms refuses ML-KEM and ML-DSA alone and prefers ML-KEM-768 to 512. The guide of TLS prefers the
  curves P-256, P-384 and P-521, and takes `x25519` and ChaCha20-Poly1305 too.

TLS 1.2 is in none of the rows. ACM 3.0 and the BSI accept it until the end of 2031, and ACM only with
*Extended Master Secret*, which OpenSSL offers and the library cannot require.

## The signature

The signature algorithms are those that the KMS may sign the handshake with, and those that your client signs with if
it has a certificate. So a KMS whose certificate has a key of another kind is refused: with the
settings of CNSA 2.0, one with an ECDSA certificate, and a test shows it. **Without this setting it would be
accepted**, because the client offers all those of its OpenSSL.

- TLS announces the list for the certificates too, so the whole chain has to be signed with it. If your
  authority signs with another algorithm, add its name.
- **Trust only the authority of the KMS** (`ca_file`): it decides what is in the chain.
- The setting is from 1.5.0 on ([decision 0076](decisions/0076-signature-algorithms-of-tls.md)).

## Revoked certificates

The CNSA profile asks the client to check whether a certificate was revoked. By default the library does not look. With
the setting `crl_file` (from 1.5.0 on; [its names](#its-names-in-each-language)) it looks in the lists (CRL)
of a file, and with `crl_pem` in those the program has in memory, for the certificate of the KMS and for each one of its chain.

- **What the file has**: the list of every authority of the chain, the root's included, in PEM, one
  after another. With one authority it is one list. Authorities usually publish them in DER:

  ```sh
  openssl crl -inform DER -in ca.crl.der -out ca.crl
  ```

  A file or a text with no list, or with something in PEM that is not one, is refused. So is a list among the
  authorities (`ca_file`, `ca_pem`), from 1.6.0 on: nobody would look at it there.

- **What does not connect**: a certificate that is in a list, and one that cannot be checked because the list of an
  authority is missing, its *Next Update* has passed, or somebody else signed it. The error says which.
- **The library never downloads it.** A task of the system does. Write another file and rename it over
  the first, so that no connection reads half of one:

  ```sh
  curl -fsS -o ca.crl.der http://pki.example.com/ca.crl &&
    openssl crl -inform DER -in ca.crl.der -out ca.crl.new &&
    mv ca.crl.new ca.crl
  ```

- **The file is read again for each connection that is opened**, with the other files of TLS, so nothing has to be restarted. A
  connection that is already open is not checked again: to stop using a KMS at once, close the client or the pool.
- **Lists in memory do not change.** They are those of the client, or of the pool, while it lives. For new ones, make
  another client. With both settings, the lists of both count.
- **Watch the date.** When a list ends and there is no other, no new connection opens. `openssl crl -in ca.crl -noout
  -nextupdate` says when.
- A listener has the two settings too, for the certificate of the server that connects to it, from 1.6.0 on
  ([decision 0089](decisions/0089-who-a-listener-lets-in.md)).
- OCSP is not used, stapled or not ([decision 0077](decisions/0077-revocation-of-the-servers-certificate.md)).

### Its names in each language

| Rust, C, C++, Python | Java, Node.js | C# | Go |
|---|---|---|---|
| `crl_file` | `crlFile` | `CrlFile` | `CRLFile` |
| `crl_files`, a list of more files, from 1.6.0 on. In Rust, `crl_file` again | `crlFiles` | `CrlFiles` | `CRLFiles` |
| `crl_pem` | `crlPem` | `CrlPem` | `CRLPEM` |

## The name of the server

A client looks for the name it connects to (`server_name`, or the host) in the *Subject Alternative Name* of the certificate of the
KMS, as RFC 9525 says, and nowhere else, with every version of OpenSSL. A certificate that has its name only in its *Common Name* is
refused, with an error that says so. Before 2.0.0 it was taken. To see whether that of your KMS has it where it is looked for:

```console
openssl s_client -connect HOST:5696 </dev/null | openssl x509 -noout -ext subjectAltName
```

If it has not, ask for another certificate; until there is one, a setting takes it by its *Common Name*:

| Rust | C, C++, Python | Java, Node.js | C#, Go |
|---|---|---|---|
| `TlsConfig::allow_common_name` | `allow_common_name` | `allowCommonName` | `AllowCommonName` |

The [programs around the library](#without-code) have it too: `allow-common-name` in the configuration file and
`--allow-common-name` in the probe, `kmipkit.allow-common-name` in Spring Boot, `KmipKit:AllowCommonName`,
`allowCommonName` in Kubernetes and `allow_common_name` in Terraform.

A TLS session is of one set of settings, so a client without this never [reuses one](#reusing-sessions) of a client that has it.
A listener that is told the names of its servers looks for them in the same places, and has the same setting. The reasons are in
[decision 0093](decisions/0095-the-name-of-the-server-as-rfc-9525-says.md).

## Reusing sessions

From 1.6.0 on, a client does not make a whole TLS handshake for each connection. The server gives it a *session* in the first
one, and the client offers it in the next: neither side signs nor sends its certificate again. It is for the connections of a pool,
one opened again after it was lost, and those of a client that opens one for each request.

The certificate of the KMS is not shown in such a handshake, so this is what holds of what a whole one checks:

| What happens to the certificate after the first connection | What the client does |
|---|---|
| Nothing | It offers a session for five minutes from the last whole handshake, and then makes another whole one. |
| It ends, or one of its chain does | It makes a whole handshake from then on, which refuses it. |
| It is revoked, and the client has `crl_file` or `crl_pem` | It never offers a session: every connection looks the certificate up. |
| It is revoked, and the client has no lists | Nothing, as always: [nobody looks](#revoked-certificates). |

- **A session is only for the same settings.** It belongs to a client or a pool (in Rust, to a `ClientBuilder` and its copies), and to one host,
  port and name of the server. A client with another certificate, key, authority or cipher has its own. A certificate that was
  renewed on disk is used by a new client, whose first handshake is whole.
- **A server that does not know the session**, because it was started again or is another one behind the same address, makes a whole
  handshake in the same connection. The program does not notice. If the server fails instead, or does not answer in the `timeout`,
  the client connects once more, without a session and with the same time again. If that works, it offers it none again.
- A ticket of TLS 1.3 is used once. No request is ever sent before the handshake ends (0-RTT).
- With TLS 1.2 a connection that reuses a session has no key exchange of its own. If your policy asks for one in every
  connection, turn reuse off or ask for TLS 1.3, which makes one each time.
- A [listener](decisions/0088-the-client-reuses-tls-sessions.md) of KMIPKit gives no sessions: every client that calls it shows
  its certificate.

To make a whole handshake for every connection:

| Rust | C, C++, Python | Java, Node.js | C# | Go |
|---|---|---|---|---|
| `TlsConfig::disable_session_reuse` | `disable_tls_session_reuse` | `disableTlsSessionReuse` | `DisableTlsSessionReuse` | `DisableTLSSessionReuse` |

The [programs around the library](#without-code) have it too, but the probe, which never reuses one: `disable-tls-session-reuse` in the
configuration file and `kmipkit.disable-tls-session-reuse` in Spring Boot, `KmipKit:DisableTlsSessionReuse`, `disableTlsSessionReuse` in
Kubernetes and `disable_tls_session_reuse` in Terraform.

The reasons are in [decision 0088](decisions/0088-the-client-reuses-tls-sessions.md).

## Which setting is wrong

A certificate that cannot be read or a wrong passphrase fails when connecting. To know it before, for example when
your program starts or reads its configuration, there is a function that checks the settings of TLS and
connects to nothing (from 1.5.0 on):

| Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|---|---|---|---|---|---|---|
| `TlsConfig::check` | `kmip_options_check_tls` | `ClientOptions.checkTls` | `ClientOptions.CheckTls` | `ClientOptions::check_tls` | `Options.check_tls` | `Options.CheckTLS` | `checkTls(options)` |

- It reads the files and gives everything to OpenSSL, as a connection does before it opens. Nothing is sent to the KMS
  and no name is looked up.
- **With a private key in an HSM**, which OpenSSL reads with a provider of its own, checking does what connecting does: it
  may load the module of the HSM and log in to the token.
- What only the KMS can tell is not checked: whether its certificate is of your authorities or is revoked, and
  whether it accepts yours.

The error is of the kind *configuration*. Its message says what is wrong, never with a secret in it, and its value
`setting` says which setting it is, for a program: the name of the field in C, the same word in the eight languages.
In Rust it is in `transport::Error::Setting`; in C in `kmip_error_values`; in the others, in the values of the
error. Connecting fails with the same error.

| `setting` | In Rust | What may be wrong |
|---|---|---|
| `ca_file` | `ca_file` | The file cannot be read, or has no certificate in PEM |
| `ca_pem` | `ca_pem` | There is no certificate in PEM |
| `certificate_file` | `identity_files` | The file cannot be read, or has no certificate in PEM, or OpenSSL refuses it |
| `certificate_pem` | `identity_pem` | The same, of the text |
| `key_file` | `identity_files` | The file cannot be read or is not a private key in PEM, or the key is of another certificate |
| `key_pem` | `identity_pem` | The same, of the text |
| `key_passphrase` | `key_passphrase` | The key is encrypted, and the passphrase is missing or wrong |
| `pkcs12` | `identity_pkcs12` | It is not a PKCS#12 archive, or has no private key, or not that of its certificate |
| `pkcs12_password` | `identity_pkcs12` | The password does not open the archive. In Java it is given with the archive, in `pkcs12` |
| `server_name` | `server_name` | It is empty, or not a name a certificate can have |
| `cipher_list` | `cipher_list` | OpenSSL has none of those cipher suites. One it does not know beside others that it does is passed over, as OpenSSL's format has it |
| `cipher_suites` | `cipher_suites` | OpenSSL does not have one of them, misspelt or of an algorithm that its FIPS provider lacks: the message says which |
| `groups` | `groups` | OpenSSL does not have one of the groups |
| `signature_algorithms` | `signature_algorithms` | OpenSSL does not have one of them: the message says which |
| `minimum_tls_version` | `minimum_version` | OpenSSL refuses that version |
| `maximum_tls_version` | `maximum_version` | It is older than the minimum |
| `crl_file` | `crl_file` | The file cannot be read, has no revocation list, or has something else in PEM |
| `crl_pem` | `crl_pem` | The same, of the text |
| `timeout` | `timeout` | It is zero (the languages that refuse a zero say it with an error of their own) |
| `connect_timeout` | `connect_timeout` | The same |
| `exchange_timeout` | `exchange_timeout` | The same |

## What to show

After connecting, the TLS details of the client give the version, the suite and the group: write them in
your program's log. They do not give the signature. With one name in the list, a connection means that one; else
`openssl s_client -connect kms.example.com:5696` shows it.

## What the settings do not cover

- **Whether a certificate was revoked**, unless you give [the lists](#revoked-certificates). The CNSA profile asks for it.
- **The KMS.** It has to have the suite and the group. No real server was tried with these settings.
- **The key lengths of the certificates**: ACM 3.0 and the BSI take RSA only from 3000 bits.

## What was read

On 2026-12-26, in the publisher's own text:

| Document | Edition |
|---|---|
| [CNSA 2.0 profile for TLS](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-07.html), Internet-Draft by the NSA | 07, 6 December 2026 |
| [ECCG Agreed Cryptographic Mechanisms](https://certification.enisa.europa.eu/publications/eucc-guidelines-cryptography_en) | 3.0, 3 December 2026 |
| [BSI TR-02102-2](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.html), on TLS | 2026-01 |
| ANSSI, [*Transition post-quantique de TLS 1.3*](https://messervices.cyber.gouv.fr/documents-guides/transition_post_quantique_tls_1_3.pdf) (FT-115) | 1.0, 2 February 2026 |
| ANSSI, [guide of cryptographic mechanisms](https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-mecanismes-crypto-3.00.pdf) (PG-083) | 3.00, 20 March 2026 |
| ANSSI, [guide of TLS](https://messervices.cyber.gouv.fr/guides/recommandations-de-securite-relatives-tls) (NT-35) | 1.2, 26 March 2020 |

**Not read**: the NSA's FAQ on CNSA 2.0, whose site refuses automated reading
([what that leaves open](agility/packs/cnsa-2.0.md)); part 1 of TR-02102; ANSSI's statement on
elliptic curves of December 2026, whose page came empty.

## How it is tested

[`crates/kmipkit/tests/tls_recipes.rs`](../crates/kmipkit/tests/tls_recipes.rs) connects with each row to a server of the
tests, which asks for a client certificate, and reads the version, the suite and the group agreed on. The
server takes one signature algorithm and no other, so a connection means both sides signed with it. A server
that has only classical groups must be refused by the rows that have none, and one with a certificate of another
algorithm by all. The tests that need ML-KEM or ML-DSA say that they were not tried where OpenSSL is older than 3.5.
The revocation lists are tried in [`tls.rs`](../crates/kmipkit/tests/tls.rs), with a chain of three.

Run on 2026-12-26 on Linux with OpenSSL 3.5.5, and again with a FIPS provider compiled from the source of
OpenSSL 3.6.3, which is not a validated module. The day after, both ways too with OpenSSL 4.0.4, which the
[packages have inside](releases.md#openssl-in-the-prebuilt-libraries) from 1.5.1 on. The tests are of the Rust library; the other
seven languages use it through its C interface, with the same settings.
