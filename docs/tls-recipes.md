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

All with **TLS 1.3 as the oldest TLS**. The names of the four settings in each of the eight languages are
in [one table](client-profiles.md#their-names-in-each-language).

| List | Cipher suites of TLS 1.3 | Key exchange groups | Certificates of both sides |
|---|---|---|---|
| CNSA 2.0 | `TLS_AES_256_GCM_SHA384` | `MLKEM1024` | ML-DSA-87, and [one step more](#the-signature) |
| ECCG ACM 3.0, what it recommends | `TLS_AES_256_GCM_SHA384` | `SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768` | ECDSA on P-384 |
| BSI TR-02102-2, 2026-01 | `TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256` | `SecP384r1MLKEM1024:secp384r1:secp521r1` | ECDSA on P-384 |
| ANSSI | `TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256` | `SecP384r1MLKEM1024:SecP256r1MLKEM768` | ECDSA on P-384 |

**Every group with `MLKEM` in its name needs OpenSSL 3.5 or later**, and a KMS whose TLS has it. With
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
    .groups("SecP384r1MLKEM1024");
let client = Client::builder("kms.example.com").tls(tls).connect()?;
println!("{:?}", client.tls_details()); // the version, the suite and the group agreed on
```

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

**No setting of the library chooses the signature algorithms.** The certificates do: yours, and that of
the KMS. The client offers all those of its OpenSSL. So with the settings of CNSA 2.0 alone it
still accepts a KMS with an ECDSA certificate, and a test shows it. Two things close that:

- **Trust only an authority that has, and signs, the right certificates** (the authority's file, `ca_file`).
  It decides what is in the chain.
- **OpenSSL's own configuration**, which the library obeys. It decides who signs the handshake: a KMS whose
  own certificate has a key of another algorithm is then refused.

  ```ini
  # tls.cnf, named by the variable OPENSSL_CONF
  openssl_conf = openssl_init
  [openssl_init]
  ssl_conf = ssl_sect
  [ssl_sect]
  system_default = tls_sect
  [tls_sect]
  SignatureAlgorithms = mldsa87
  ```

  For the European lists the value is `ecdsa_secp384r1_sha384`. The client announces it for the certificates
  too, so sign the whole chain with it.

The CNSA profile asks the client to offer ML-DSA-87 first, so **CNSA 2.0 needs both, the authority and
that file**: the settings alone do not meet it. What to know of the file:

- It is for **every** TLS connection that the process makes with that OpenSSL, not only those to the KMS.
- OpenSSL reads it once, when the process first uses it. If you have one for the
  [FIPS provider](fips.md#running-a-program-with-it), put the sections together.
- `mldsa87` needs OpenSSL 3.5 or later.
- Tried with the Rust library and the system's OpenSSL. A package with OpenSSL inside has a copy of
  its own ([which](fips.md#asking-the-library)). The [PKCS#11 module](pkcs11.md) of a release with OpenSSL
  inside reads no configuration.

## What to show

After connecting, the TLS details of the client give the version, the suite and the group: write them in
your program's log. They do not give the signature: the certificates show it, or
`openssl s_client -connect kms.example.com:5696`.

## What the settings do not cover

- **Whether a certificate was revoked.** The library does not check it. The CNSA profile asks for it.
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
that has only classical groups must be refused by the rows that have none. The file of OpenSSL is tried
with both values. The tests that need ML-KEM or ML-DSA say that they were not tried where OpenSSL is older than 3.5.

Run on 2026-12-26 on Linux with OpenSSL 3.5.5, and again, but for the file, with a FIPS provider compiled from
the source of OpenSSL 3.6.3, which is not a validated module. The tests are of the Rust library; the other
seven languages use it through its C interface, with the same settings.
