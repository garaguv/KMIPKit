# Interoperability: real servers

A KMIP server implements the part of the standard it needs, and not always
as the standard says. This page is about meeting real ones:

- [Standard first, flexible on request](#standard-first-flexible-on-request):
  what the library does when a server is not strict.
- [Quick tests against a real server](#quick-tests-against-a-real-server):
  six tests of the library, and one more of its asynchronous client; a
  minute.
- [Verifying a server completely](#verifying-a-server-completely): some
  620 checks and a report.
- [Servers tested](#servers-tested): the record. Five so far: Eviden KMS (formerly Cosmian KMS)
  5.31.0 (first as 5.30.0), Utimaco ESKM 8.54.9 (first as 8.50.0), the PQCToday KMIP
  server 0.17.0, the server of PyKMIP 0.11.0 and keytend-kmip-server 0.10.0-rc.1.
- [Marking code written for a server](#marking-code-written-for-a-server):
  the `INTEROP` note.

## Standard first, flexible on request

The library does what KMIP says, and only that, unless it is told otherwise.
What a server needs beyond that is a setting, never a change of the default,
and the settings a known server needs are kept together in its **profile**
([profiles.md](profiles.md)):

```rust
let client = Client::builder("kms.example.com")
    .tls(tls)
    .profile(kmipkit::profiles::cosmian_kms("5.30.0")?)
    .connect()?;
```

A program that talks to several servers gives each connection its server's
profile and never asks which server it talks to. What the connection or a
call says explicitly comes before the profile, and the profile before the
standard ([decision 0022](decisions/0022-server-profiles-and-settings-precedence.md)).

Which profile a server needs can be asked of it: `client.detect_profile()`
sends *Query* and names the product and its profile, without applying
anything. A server the library has no profile for gets one as a file,
loaded at run time (`Profile::from_file`, with the feature
`profile-files`; the C library and the bindings always have it), in the
[format of the built-in ones](profiles/format.md)
([decision 0031](decisions/0031-discovering-and-loading-server-profiles.md);
[profiles.md](profiles.md#detecting-the-profile-of-a-server)).

The settings that change what is written or read, each also on a call
(`client.get(id).mask_names(MaskNames::Number)`) and on a batch:

| Setting (`Client::builder`, a call, a batch) | Default: the standard | The alternative | For |
|---|---|---|---|
| `.enumeration_names(EnumerationNames::...)` | `ByName`: `"SHA_256"`, the form of KMIP's examples and test cases; a value that only a later version than that of the message defines, in hexadecimal. | `Hexadecimal`: `"0x00000006"`, the other form the Profiles define (2.1 §5.4.1.6.7, §5.5.1.6.7). | A server that does not read every name in JSON or XML. |
| `.mask_names(MaskNames::...)` | `ByName`: `"Encrypt\|Decrypt"` (XML: `"Encrypt Decrypt"`), the form of every mask of KMIP's test cases. | `Number`: `12`, the other form the Profiles define (2.1 §5.4.1.6.4, §5.5.1.6.4). | A server that reads masks only as numbers. |
| `.unreadable_attributes(UnreadableAttributes::...)` | `Fail`: a response with an attribute that is not as KMIP defines it is not read. | `Keep`: the response is read without those attributes, which stay, as they arrived, in its `unread_attributes` field. | A server whose attributes are not all as KMIP defines them. |
| `.extension_names(ExtensionNames::...)` | `Hexadecimal`: a vendor's items have no name in KMIP. | `ByName`: the names of the declared vendors ([vendors.md](vendors.md)). | A product that only reads its own items by name. |
| `.tag_names`, `.json_numbers`, `.json_date_times`, `.structure_types`, `.xml_namespace` | The forms of KMIP's examples. | The other forms the Profiles define. | A server that reads only those ([profiles.md](profiles.md#every-point-where-servers-differ)). |
| `.text_reading(TextReading::...)` | `Lenient`: also reads a name that differs from KMIP's only in underscores or in upper and lower case, and a short hexadecimal number. | `Strict`: only the forms the Profiles define. | A test of a server's conformance. |
| `.negotiation(Negotiation::...)`, the connection only | `UnreadableIsRefusal`: an unreadable answer to *Discover Versions* is a refusal of that version. | `OnlyRefusals`: it ends the agreement with its error. | To see that error. |

Reading always accepts every form the Profiles define, whatever the
settings say.

## Quick tests against a real server

`crates/kmipkit/tests/interop.rs` runs the client against a real KMIP server.
The tests are ignored by default (the checks of a change have no server); they run when asked for,
with the server described in environment variables:

```bash
KMIPKIT_INTEROP_HOST=kms.example.com \
KMIPKIT_INTEROP_CA=ca.pem \
KMIPKIT_INTEROP_CERT=client-cert.pem \
KMIPKIT_INTEROP_KEY=client-key.pem \
cargo test -p kmipkit --test interop -- --ignored --nocapture --test-threads 1
```

| Variable (`KMIPKIT_INTEROP_...`) | Meaning | Default |
|---|---|---|
| `HOST` | Host name or address of the server. Required. | |
| `PORT` | Port. | 5696 |
| `CA` | PEM file with the authority that signed the server's certificate. | the system's authorities |
| `CERT`, `KEY` | PEM files with the client certificate and its private key. | no client certificate |
| `PKCS12`, `PKCS12_PASSWORD` | A PKCS#12 archive with the client certificate and key, instead of `CERT` and `KEY`. | |
| `SERVER_NAME` | The name in the server's certificate, when it is not `HOST`. | `HOST` |
| `INSECURE` | `1`, `true`, `yes` or `on`: accept any server certificate. | verify |
| `CIPHER_LIST` | TLS 1.2 cipher suites, in OpenSSL's format. | OpenSSL's defaults |
| `HTTPS_PATH` | Use HTTPS, with this path (`/kmip`). | straight over TLS |
| `ENCODING` | `ttlv`, `json` or `xml`. | `ttlv` |
| `VERSION` | `2.0`, `2.1` or `3.0`. | negotiated with *Discover Versions* |
| `USERNAME`, `PASSWORD` | A *Username and Password* credential sent with every request. | none |
| `VENDOR` | `cosmian`: tells the client the server is Eviden KMS 5.30.0 ([vendors.md](vendors.md)) and runs the test of its extensions. | no vendor |
| `EXTENSION_NAMES` | `hexadecimal` or `names`: how vendor items are written in JSON and XML. | `hexadecimal` |
| `ENUMERATION_NAMES` | `names` or `hexadecimal`: how KMIP's enumeration values are written in JSON and XML (`EnumerationNames`). | `names` |
| `CONNECTION` | `persistent` or `per-request`: whether the connection stays open between requests or one is opened and closed for each (`Connection`). | `persistent` |
| `UNREADABLE_ATTRIBUTES` | `fail` or `keep`: what to do with an attribute of a response that is not as KMIP defines it (`UnreadableAttributes`). | `fail` |
| `MASK_NAMES` | `names` or `numbers`: how masks are written in JSON and XML (`MaskNames`). | `names` |
| `PROFILE` | A server profile, the product and its version: `Cosmian KMS 5.30.0` ([profiles.md](profiles.md)). A variable above comes before it, unless it says its own default: that one does not undo what the profile sets. | no profile |

### What the tests do

| Test | Operations |
|---|---|
| `the_server_says_what_it_supports` | Discover Versions, Query; prints the answers. Run it first. |
| `a_symmetric_key_lives_and_dies` | Create, Get, Get Attributes, Locate, Activate, Revoke, Destroy. |
| `a_registered_key_comes_back_the_same` | Register, Get, Destroy. |
| `a_batch_creates_activates_and_reads_a_key` | Create, Activate and Get in one message, the last two on the ID Placeholder. |
| `the_server_encrypts_and_decrypts` | Create, Activate, Encrypt, Decrypt (AES-GCM), Revoke, Destroy. |
| `cosmian_takes_and_gives_its_own_items` | Only with `VENDOR=cosmian`: Create Key Pair, Activate, Certify with the subject in Eviden KMS's own structure, Get; Create Key Pair (Ed25519), Get Attributes, whose curve is a value of Eviden KMS's. In JSON it needs `EXTENSION_NAMES=names` (see below). |
| `the_asynchronous_client_does_the_same` | Only with `--features tokio`: the asynchronous client and its pool. Create, Get, Locate, Activate; Get Attributes and Get Attribute List in one message; Encrypt and Decrypt (AES-GCM) from six tasks over three connections; Revoke, Destroy. |

Each test creates the objects it uses, with names starting with
`kmipkit-interop-`, and destroys them at the end. A test that fails halfway
may leave its object behind.

## Verifying a server completely

The tests above are a quick look. The complete verification is a project of
its own, [`verifications/`](../verifications/README.md), so that the same
checks run against any KMIP server and return the same document.

> [!WARNING]
> Run it against a test server, never against the one with your keys. It creates,
> revokes and destroys objects.
>
> - **Constraints or defaults that the server has of its own change the results**: it may
>   refuse or fill in what a check sends, so a failure may be theirs. The program asks for
>   them before the first check, and warns on the screen and at the top of the report.
> - **`--server-settings` changes them for every client** while some checks run. They are
>   put back after each check, but not if the run is stopped (Ctrl-C). Without the option
>   they are not touched.
> - If at the end they are not those of before, the program says which there were, and ends
>   with 1. It does not show a value that may say something of somebody: write yours down
>   first, with *Get Constraints*, and *Query* with *Query Defaults Information*.

```bash
cargo run -p kmipkit-verify -- --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem
```

It tries everything KMIP defines (operations, messages, object types, key
formats, algorithms, attributes: some 620 checks) in every KMIP version the
server offers and over every transport asked for, and writes
`<server>-results.md`: table by table, what the server does, and for every
check that did not pass, what was sent and what came back. `cargo xtask
server-pages --report <server>-results.md` copies it into the page of the
server in `docs/interop/`.

Every check is tried two ways: first **the standard way** (the library as it
is by default, strictly what KMIP says), and, only if that does not pass,
**the flexible way** (with `EnumerationNames::Hexadecimal`,
`MaskNames::Number` and `UnreadableAttributes::Keep` of
[the section above](#standard-first-flexible-on-request), and the vendor's
names when it is given). A check that passes
either way counts as compatible, and the report says which; it fails only if
both ways fail, and then the report shows the flexible way's outcome, the
furthest the check got, with the standard way's failure as a note.

The same verification exists in C, Java, C#, C++, Python, Go and Node.js, written with each
language's library, with the same options and the same report:
[`verifications/`](../verifications/README.md) has them all, and
`cargo xtask verify` with the same options runs the eight and compares them; with
`--published`, on the packages that the registries serve.

With `--profile FILE`, it takes the flexible way from a profile instead
([how](../verifications/runners/rust/README.md#with-a-profile)). The whole way with a
server nobody has tried is in [adding-a-server.md](adding-a-server.md).

To find out which settings a server needs, and not everything it does, use
[`kmipkit-probe`](probe.md): it measures each setting, writes the server's
profile, and destroys the few objects it makes. It is the same from every
language, so one run is enough for all.

## Servers tested

When a server is tested, a row is added here with the date, the server and
its version, the KMIP version negotiated, the transports and encodings
tried, and what failed. A difference between a server and the
specification is recorded as a row first; whether and where the code
accommodates it is decided afterwards.

| Date | Server | KMIP | Transport | Result |
|---|---|---|---|---|
| 2026-12-07 | Eviden KMS 5.30.0 (Docker, non-FIPS, mutual TLS) | 2.1 (negotiated), 2.0 | TTLV over TLS, port 5696 | All four tests pass. |
| 2026-12-07 | Eviden KMS 5.30.0 | 2.1 (negotiated), 2.0 | TTLV over HTTPS, port 9998, `/kmip` | All four tests pass. |
| 2026-12-07 | Eviden KMS 5.30.0 | 2.1 (negotiated), 2.0 | JSON over HTTPS, port 9998, `/kmip` | All four tests pass. |
| 2026-12-07 | Eviden KMS 5.30.0 | 2.1 | XML over HTTPS; JSON over TLS | Not offered by the server (HTTP 422; connection closed). |
| 2026-12-08 | Eviden KMS 5.30.0, its extensions (`VENDOR=cosmian`) | 2.1 | TTLV over TLS and over HTTPS | `cosmian_takes_and_gives_its_own_items` passes. |
| 2026-12-08 | Eviden KMS 5.30.0, its extensions | 2.1 | JSON over HTTPS, `EXTENSION_NAMES=names` | Passes: the server takes its structure by name and its curve name is read. |
| 2026-12-08 | Eviden KMS 5.30.0, its extensions | 2.1 | JSON over HTTPS, vendor items in hexadecimal | *Certify* refused ("the subject name is not found in the attributes"): the server does not read its own tag written `0x540001`. |
| 2026-12-08 | Eviden KMS 5.30.0 | 2.1 | JSON over HTTPS, `ENUMERATION_NAMES=hexadecimal`, `UNREADABLE_ATTRIBUTES=keep`, `VENDOR=cosmian`, `EXTENSION_NAMES=names` | All six tests pass, the batch with the ID Placeholder included. |
| 2026-12-08 | Eviden KMS 5.30.0, `CONNECTION=per-request` | 2.1 | TTLV over TLS; TTLV and JSON over HTTPS (JSON with `ENUMERATION_NAMES=hexadecimal`, `EXTENSION_NAMES=names`) | All six tests pass. |
| 2026-12-08 | Eviden KMS 5.30.0, the asynchronous client (`--features tokio`) | 2.0, 2.1 | TTLV over TLS (also with `CONNECTION=per-request`); TTLV and JSON over HTTPS (JSON with the flexible options) | `the_asynchronous_client_does_the_same` passes: the life of a key, a batch, and six tasks encrypting over a pool of three connections. |
| 2026-12-10 | Eviden KMS 5.30.0, measured by `kmipkit-probe` 0.1.0 (`--vendor cosmian`) | 2.0, 2.1 | TTLV over TLS; TTLV and JSON over HTTPS | The same six settings as `profiles/cosmian-kms/profile.yaml`. Its five other settings: four work as the standard says, and `xml_namespace` cannot be measured without XML. [What was left on the server](probe.md#what-kmip-cannot-erase): the records of the six objects, *Destroyed*. |
| 2026-12-12 | Eviden KMS 5.30.0, the complete verification in Rust, C, Java, Python and Go, with the table *Crypto-agility* and TLS 1.3 with `X25519MLKEM768` | 2.0, 2.1 | TTLV over TLS; TTLV and JSON over HTTPS | 2521 of 3588 checks pass (1756 the standard way), the same in the five languages. TLS 1.3 with `X25519MLKEM768` alone works; re-encrypting in one batch with *Ephemeral* does not (D27), nor *Rotate Automatic* as shipped (D28), and *Register* leaves no *Last Change Date* (D29). |
| 2026-12-13 | Eviden KMS 5.30.0, the complete verification in the five languages, with the checks of the mark of `kmipkit-agility` | 2.0, 2.1 | TTLV over TLS; TTLV and JSON over HTTPS | 2545 of 3618 checks pass (1772 the standard way), the same in the five languages. One *Application Specific Information* is kept by *Create*, *Create Key Pair* (both keys), *Register* and *Re-key*, with 1024 characters of data; two in one request are refused (D30). [What it means for the mark](agility.md#which-policies-each-object-was-made-under). |
| 2026-12-15 | Eviden KMS 5.30.0, the rotation and the inventory of `kmipkit-agility` (example `policy_rotate`) | 2.1 | TTLV over TLS | Works for a symmetric key and an RSA pair. The old key is deactivated at once, also with an *Offset*, which leaves no *Active* key until it passes. After a *Re-key* the *Rotate Interval* comes as a Long Integer (D7): the rotation and the inventory read the rest with `UnreadableAttributes::Keep` on their own calls, and take that attribute for unknown. |
| 2026-12-15 | Eviden KMS 5.30.0, the migration, the re-encryption and the two signatures of `kmipkit-agility` (example `policy_migrate`) | 2.1 | TTLV over TLS | Works: AES-128 to AES-256, the links written by the client, the name moved with *Delete Attribute* and *Modify Attribute*, and signatures of RSA and Ed25519. The data is re-encrypted only through the client (D27). An object whose only name was deleted says a *Name* with nothing in it, which is taken for none; two keys may have the same name. |
| 2026-12-16 | Eviden KMS 5.30.0, the complete verification in the seven languages, with the checks of policies (*Policy: ...*), done with the crypto-agility package of each | 2.0, 2.1 | TTLV over TLS; TTLV and JSON over HTTPS | 2635 of 3714 checks pass (1834 the standard way), the same in the seven languages. Keys by recipe, rules, the mark, the inventory, rotation, migration and two signatures work; re-encrypting inside the server does not (D27), and through the program it does. |
| 2026-12-16 | Eviden KMS 5.30.0, the complete verification in the seven languages, with stricter checks | 2.0, 2.1 | TTLV over TLS; TTLV and JSON over HTTPS | 2635 of 3714 checks pass (1828 the standard way), the same in the seven languages. The six that changed pass over JSON only the flexible way: the checks of the *Login* ticket now create a key with it. Over HTTPS the server closes the connection after a *Validate* that answers Invalid ([D31](interop/cosmian-kms-5.31.0.md#d31-over-https-the-connection-is-closed-after-a-validate-that-answers-invalid)). |
| 2026-12-11 | Utimaco ESKM 8.50.0 (virtual appliance, mutual TLS), measured by `kmipkit-probe` 0.1.0 | 3.0 (negotiated), 2.1, 2.0 | TTLV over TLS, port 5696 | One setting needed, in 2.0 and 2.1: `unreadable_attributes: keep` (the server sends *Object Class*, an attribute of 3.0). The record of its one object is left, *Destroyed*. |
| 2026-12-11 | Utimaco ESKM 8.50.0, the complete verification in Rust, C, Java, Python and Go | 2.0, 2.1, 3.0 | TTLV over TLS, port 5696 | 339, 360 and 358 of 575 checks pass, the same in the five languages. The server offers no KMIP over HTTPS, JSON or XML. The report is in the history of the repository (commit `afc069d`). |
| 2026-12-12 | Utimaco ESKM 8.54.9 (the same appliance, upgraded), measured by `kmipkit-probe` 0.1.0 | 3.0 (negotiated), 2.1, 2.0 | TTLV over TLS, port 5696 | The same one setting, now the built-in profile `utimaco_eskm`. |
| 2026-12-12 | Utimaco ESKM 8.54.9, the complete verification in the five languages, compared with what its guide documents | 2.0, 2.1, 3.0 | TTLV over TLS, port 5696 | 367, 389 and 384 of 582 checks pass, the same in the five languages; 184 of the 206 things the guide documents pass with every check. |
| 2026-12-16 | Utimaco ESKM 8.54.9, the complete verification in Rust, C, Java, C#, C++, Python and Go, with the table *Crypto-agility* | 2.0, 2.1, 3.0 | TTLV over TLS, port 5696 | 396, 418 and 411 of 615 checks pass, the same in the seven languages. [Report and analysis](interop/utimaco-eskm-8.54.9.md). |
| 2026-12-17 | PQCToday KMIP server 0.17.0, the complete verification in Rust, C, Java, C#, C++, Python and Go, with the table *Crypto-agility* | 3.0 | TTLV over TLS 1.3, port 5696, a connection for each request | 296 of 615 checks pass, the same in the seven languages. [Report and analysis](interop/pqctoday-kmip-0.17.0.md). |
| 2026-12-22 | Eviden KMS 5.30.0, the complete verification in the seven languages, with the checks of envelope encryption (*Envelope: ...*), and what is new in 1.2.0 | 2.0, 2.1 | TTLV over TLS; TTLV and JSON over HTTPS | 2659 of 3738 checks pass (1844 the standard way), the same in the seven languages; only the four new rows changed. `kmipkit rewrap-all`, the inventory in its four formats, metrics and traces, the encrypted columns and the 98 runs of examples of crypto-agility and envelopes work. |
| 2026-12-22 | PQCToday KMIP server 0.17.0, the same | 3.0 | TTLV over TLS 1.3, port 5696, a connection for each request | 300 of 619 checks pass, the same in the seven languages; only the four new rows changed. The same works, and the post-quantum examples; but not replacing a policy kept on the KMS ([P36](interop/pqctoday-kmip-0.17.0.md#p36-register-refuses-the-name-of-a-destroyed-object)). |
| 2026-12-22 | Utimaco ESKM 8.54.9, the complete verification in the seven languages, with the checks of envelope encryption, and what is new in 1.2.0 | 2.0, 2.1, 3.0 | TTLV over TLS, port 5696 | 400, 422 and 415 of 619 checks pass, the same in the seven languages; only the four new rows changed. `kmipkit rewrap-all`, the inventory in its four formats, the envelope, metrics and traces, the encrypted columns, and 84 of the 91 runs of examples of crypto-agility work; the server has neither the post-quantum algorithms ([E11](interop/utimaco-eskm-8.54.9.md#e11-create-key-pair-of-a-post-quantum-algorithm-asks-for-a-cryptographic-length)) nor the Ed25519 that the second signature of the other seven needs. |
| 2026-12-23 | Eviden KMS 5.30.0, the complete verification in Rust and Python, with the ten checks of 1.3.0 (JWS, keys for a cloud, certificates, moving keys), and what is new in 1.3.0 | 2.0, 2.1 | TTLV over TLS; TTLV and JSON over HTTPS | 2713 of 3798 checks pass (1880 the standard way), the same in both; nothing that was there before changed. Of the new ones only *Certificates: one issued again* does not pass ([D32](interop/cosmian-kms-5.31.0.md#d32-re-certify-deactivates-the-old-certificate)). [Moving keys](transfer.md#what-each-server-does), [keys for a cloud](byok.md), [JWT](jwt.md), [platform keys](platform-keys.md), secrets as settings, the envelope, the blind index and the [PKCS#11 module](pkcs11.md#how-it-is-tested) work; Ed448 keys do not leave the server. |
| 2026-12-23 | Utimaco ESKM 8.54.9, the complete verification in Rust and Python, with the same ten checks, and what is new in 1.3.0 | 2.0, 2.1, 3.0 | TTLV over TLS, port 5696 | 405, 427 and 420 of 629 checks pass, the same in both; nothing that was there before changed. Of the new ones five pass and five do not: a signature with RSASSA-PSS ([E29](interop/utimaco-eskm-8.54.9.md#e29-the-salt-of-rsassa-pss-is-always-the-longest)), one of a digest with PKCS#1 v1.5 ([E5](interop/utimaco-eskm-8.54.9.md#e5-sign-with-digested-data-hashes-again)), an EC pair made there (E6), Ed25519, and a key wrapped for a cloud (E4). [Moving keys](transfer.md#what-each-server-does), [JWT](jwt.md) and [platform keys](platform-keys.md) with RSA PKCS#1 v1.5 and registered EC keys, [certificates](certificates.md) and their renewal, secrets as settings, the envelope, the blind index and the [PKCS#11 module](pkcs11.md) work. |
| 2026-12-24 | Eviden KMS 5.30.0, the released files of 1.3.0 for Terraform (OpenTofu 1.13.13), Kubernetes (1.37.0) and PKCS#11 (a token with a PIN; `pkcs11-tool`, OpenSSL and nginx) | 2.1 | TTLV over TLS; the first two also JSON over HTTPS, with the profile | [Terraform](terraform.md#build-and-test-it) and [Kubernetes](kubernetes.md#build-and-test-it) work, also when the KMS stops half way, and so do [the programs](pkcs11.md#how-it-is-tested). The server takes [any PIN](pkcs11.md#the-pin). |
| 2026-12-24 | Utimaco ESKM 8.54.9, the released files of 1.3.0 for Terraform (OpenTofu 1.13.13), Kubernetes (the operator and the CSI provider without a cluster) and PKCS#11 (`pkcs11-tool`, OpenSSL and nginx) | 3.0 (negotiated), 2.1 | TTLV over TLS, port 5696 | [Terraform](terraform.md#build-and-test-it) and [Kubernetes](kubernetes.md#build-and-test-it) work, but destroying needs KMIP 2.1 ([E10](interop/utimaco-eskm-8.54.9.md#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied)) and there are no EC pairs (E6). A second change of a name leaves the old one ([E30](interop/utimaco-eskm-8.54.9.md#e30-modify-attribute-of-a-name-may-leave-the-old-one)). [TLS](pkcs11.md#how-it-is-tested) works with an EC key, not with RSA (E29). |
| 2026-12-26 | Eviden KMS 5.30.0, the complete verification in the eight languages, with the check of the longest response a client takes (*Maximum Response Size*) | 2.0, 2.1 | TTLV over TLS; TTLV and JSON over HTTPS | 2719 of 3804 checks pass (1886 the standard way), the same in the eight languages; nothing that was there before changed. |
| 2026-12-27 | Eviden KMS 5.31.0, the complete verification in the eight languages, with the suites of KMIPKit 1.5.0 | 2.0, 2.1 | TTLV over TLS; TTLV and JSON over HTTPS | 2583 of 3336 checks of the suite `kmip` pass (1770 the standard way), and 135 of 141 of what it adds to KMIP. Rust did it all, and the eight said the same of KMIP 2.1 over TTLV on TLS. [What changed from 5.30.0, and the other suites](interop/cosmian-kms-5.31.0.md). |
| 2026-12-27 | PQCToday KMIP server 0.17.0, the same | 3.0 | TTLV over TLS 1.3, port 5696, a connection for each request | 319 of 614 checks of the suite `kmip` pass, the same in the eight languages. [What changed, and the other suites](interop/pqctoday-kmip-0.17.0.md). |
| 2026-12-30 | PyKMIP 0.11.0 (its server, on Python 3.12), with a build of KMIPKit 1.6.1: the suite `kmip` in the eight languages, `data`, `client`, `agility`, `signing`, `transfer` and `oasis` in Rust, and `kmipkit-probe` | 2.0, the only version that both have | TTLV over TLS 1.2 | 118 of 535 checks of the suite `kmip` pass. A request that the server cannot read is answered in KMIP 1.0 ([K1](interop/pykmip-0.11.0.md#k1-a-request-it-cannot-read-is-answered-in-kmip-10)). [Report and analysis](interop/pykmip-0.11.0.md). |
| 2026-12-30 | keytend-kmip-server 0.10.0-rc.1, a server for tests, the suite `kmip` in the eight languages with a build of KMIPKit 1.6.1, the other suites in Rust, and `kmipkit-probe` | 2.0, 2.1, 3.0 | TTLV over TLS; TTLV, JSON and XML over HTTPS | 5432 of 6812 checks of the suite `kmip` pass, all the standard way, with the same outcome over the four transports. The first server that speaks XML to the library. [Report and analysis](interop/keytend-kmip-server-0.10.0-rc.1.md). |
| 2026-12-30 | Eviden KMS 5.31.0, the suite `kmip` in the eight languages with a build of KMIPKit 1.6.1, and the other suites in Rust | 2.0, 2.1 | TTLV over TLS; TTLV and JSON over HTTPS | 2577 of 3336 checks of the suite `kmip` pass (1756 the standard way), with the same outcome in the eight. [What changed since 1.5.0](interop/cosmian-kms-5.31.0.md). |

No other server has been tested.

### Cosmian KMS 5.30.0

It is Eviden KMS now. The server still identifies itself by its old name, `Cosmian KMS`.

The server supports KMIP 1.0 to 2.1, not 3.0. What it does differently from
the specification, and what the library does about it is in the table below.

The differences were reported to Cosmian
(<https://github.com/Cosmian/kms/issues/1674>), which accepted most of them as
defects of the server and asked nothing of the client:
[what Cosmian answered](interop/cosmian-kms-5.31.0.md#what-cosmian-answered)
has the issue that tracks each. 5.31.0, run on 2026-12-27, has the first fixes:
an *Asynchronous Indicator* Mandatory is refused, *Rotate Name* is read as KMIP
2.1 writes it, a public key is given in X.509, and an answer in KMIP 2.0 no longer has
attributes of 2.1 (D9). Only the last one is in this table, in a row with two others that are
as they were. So 5.31.0 needs the same settings, those of the profile of 5.30.0. When a release no longer needs a setting, its row in
`profiles/cosmian-kms/profile.yaml` gets an `until`. Two differences of this table are not in that report:
masks as numbers in JSON, and the answer to KMIP 3.0.

Every setting below is in the profile `profiles::cosmian_kms("5.30.0")`
(`profiles/cosmian-kms/profile.yaml`, the row of the setting's name), with
its date, change, reason, standard and test: a connection with the profile
needs nothing else to be read. **It does not mend what the server does wrong and
answers with *Success***: the first three rows.

| Difference | Handling | Profile row |
|---|---|---|
| *Sign* with RSA and *Padding Method* PKCS#1 v1.5 gives a signature of another scheme, RSASSA-PSS, and says *Success* ([D10](interop/cosmian-kms-5.31.0.md#d10-sign-with-pkcs1-v15-padding-returns-rsassa-pss)). | Not detected in a *Sign* of the program: say the scheme with the *Digital Signature Algorithm*. [JWS](jwt.md) does, and checks what comes back. | none |
| *Sign* with ECDSA P-384 or P-521 ignores the *Hashing Algorithm* and signs over SHA-256, and says *Success* ([D11](interop/cosmian-kms-5.31.0.md#d11-ecdsa-ignores-the-hashing-algorithm)). | The same: the hash is honoured in the *Digital Signature Algorithm*. | none |
| *Locate* ignores the attributes it does not index, and gives objects that do not have them ([D12](interop/cosmian-kms-5.31.0.md#d12-locate-ignores-attributes-it-does-not-index)). | Not detected. Before revoking or destroying what it gives, search by *Name*, *Object Group*, *Link*, *Application Specific Information* or *State*, which do filter, or read each object's attributes. | none |
| A request in KMIP 3.0 is answered with a message that says 3.0 in its header but has the 2.x layout (*Batch Count*); in JSON, with an unknown *Result Reason* name. | `Negotiation::UnreadableIsRefusal`, the default: an answer the client cannot read is a refusal of that version, and the next one is tried. | `negotiation` |
| In JSON, mask values written as bit names (`"Encrypt\|Decrypt"`) are rejected; numbers are required. | **Setting:** `MaskNames::Number` writes masks as numbers, the other form the Profiles define. The default writes names, the form of KMIP's test cases. Reading accepts both. | `mask_names` |
| In JSON, enumeration names do not follow the Profiles' normalization: `Invalid_Message`, `SHA256` (normalized: `InvalidMessage`, `SHA_256`). | `TextReading::Lenient`, the default: the XML and JSON decoders accept a name that differs from one value's only in underscores or in upper and lower case. The encoders write the normalized name. | `text_reading` |
| In JSON, twelve tags of its answers are not in the Profiles' normalization: `CertificateSubjectCn` (normalized: `CertificateSubjectCN`), and so `OU`, `ST`, `UID`, `DC` and `DNQualifier`, of the subject and of the issuer. Every *Get Attributes* of a certificate has them ([D35](interop/cosmian-kms-5.31.0.md#d35-tags-of-a-certificate-in-another-case)). | The same setting: from 1.5.0 on it reads the names of tags too, and in any case. Before, the whole answer was refused: use TTLV. | `text_reading` |
| In JSON, the server rejects every normalized enumeration name that has an underscore (`SHA_256`, `PKCS_8`, `X_509`, `P_256`): discrepancy D1 of the [full report](interop/cosmian-kms-5.31.0.md#the-differences). It reads the numbers. | **Setting:** `EnumerationNames::Hexadecimal` writes every enumeration value as its number in hexadecimal, which the Profiles define too. | `enumeration_names` |
| *Certify* reads the subject only from a structure with a tag of its own (`540001`, *Certificate Attributes*); in JSON, only when that tag is written by name, not in hexadecimal as the Profiles say. Its JSON responses name its own enumeration values (`CURVEED25519`). | Not an accommodation of the standard code: the items are in `vendors/cosmian/`, used through `vendors::cosmian` ([vendors.md](vendors.md)); `cosmian::CertificateAttributes` builds the structure with every field the server requires ([by name](vendors.md#vendor-structures-by-name)), in every binding. In JSON, `.vendor(cosmian::version(5, 30, 0))` reads the names (the profile tells it) and `.extension_names(ExtensionNames::ByName)` writes them. | `extension_names` |
| *Certify* of a public key, in a request that names no authority, gives a self-signed certificate: its issuer is its subject, and its signature is verified with its own public key. Not a difference from the standard: KMIP leaves to the server which authority signs then. Measured on 2026-12-25 over KMIP 2.1, TTLV over TLS, with `bindings/python/examples/certificate.py`. | Nothing. The certificate examples of Rust, C, Java, Python, Go and Node.js make that private key with *Certificate Sign*. | none needed |
| The TLS port keeps the connection open after a response. | Nothing: the client reuses it. | none needed |
| In JSON, a *Unique Identifier* written as the Enumeration `IDPlaceholder` is taken for the text of an identifier ("object not found for identifier IDPlaceholder"). In TTLV the same request works, and in JSON so does leaving the identifier out (valid in KMIP 2.x only). | The same setting: with `EnumerationNames::Hexadecimal` the placeholder travels as `"0x00000001"` and the server takes it. By default `a_batch_creates_activates_and_reads_a_key` fails over JSON for this reason (discrepancy D2). | `enumeration_names` |
| Attributes that are not as KMIP defines them in the answer to an ordinary *Get Attributes* or *Export*: *Short Unique Identifier* as a Text String, *Rotate Interval* and others as a Long Integer, KMIP 2.1 attributes in a 2.0 response (D6, D7, D9; the last one is fixed in 5.31.0). | **Setting:** `UnreadableAttributes::Keep` reads the response without them and keeps them in `unread_attributes`. By default the response fails. | `unreadable_attributes` |
| An Ed25519 public key is given as a *Transparent EC Public Key* with a *Recommended Curve* of its own (`80000001`). | None needed by the caller: [signing for other libraries](platform-keys.md) and [JWS](jwt.md) read the key by its *Cryptographic Algorithm* and its size. | none needed |
| *Get* of a symmetric key wrapped is refused if it names a *Key Format Type*, *Raw* included. | None needed by the caller: [taking a key to a cloud](byok.md) names none for them, checks the one that comes, and names PKCS#8 for private keys. | none needed |
| The *Digest* of AES and RSA keys it makes, and of keys it keeps wrapped, is not that of the *Key Material* ([D33](interop/cosmian-kms-5.31.0.md#d33-the-digest-of-some-keys-is-not-of-their-key-material)). | Moving keys to another server takes a key whose use was checked for the same one, whatever its *Digest* says, and with *Import* a wrapping key with another *Digest* is a note ([transfer.md](transfer.md)). | none needed |
| An EC or ECDSA key that is registered or imported is said to be of ECDH ([D34](interop/cosmian-kms-5.31.0.md#d34-an-ec-key-that-is-registered-is-said-to-be-of-ecdh)). | None: the key signs all the same. A pair that is [moved to it](transfer.md) is told as `differs`. | none needed |
| A key wrapped with AES-GCM has its IV inside, and that of *Key Wrapping Data* is not read ([D36](interop/cosmian-kms-5.31.0.md#d36-a-key-wrapped-with-aes-gcm-has-its-iv-inside)). | None: the bytes are given as they come. Who unwraps takes the IV from the first 12, or uses AES Key Wrap with Padding. | none needed |

When the server refuses a request for one of these reasons, the hint of the
error ([diagnostics](diagnostics.md)) names the setting and the profile; a
request refused as malformed in JSON or XML on a connection without a
profile, and every hint that names the profiles, also say to detect the
server's (`client.detect_profile()`). The profile recognises the server by
the *Vendor Identification* `cosmian` and the *Server Name* `Cosmian KMS`
of its answer to *Query*, and the version by its *Server Version*
(`5.30.0`; measured over TTLV and JSON on 2026-12-10).

The quick tests do not exercise key pairs, signatures, MAC, certificates,
attribute changes, *Export*/*Import*, *Re-key* or split keys against this
server; the complete verification does.

#### The complete verification

Each verified server has one page in `docs/interop/`, for Eviden KMS
[`cosmian-kms-5.31.0.md`](interop/cosmian-kms-5.31.0.md):

- the tables of what was measured, next to what Eviden KMS's documentation
  claims (`verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims`), with a comment
  on each row that does not pass: whose it is, and the difference that
  explains it. Generated, but for the analysis.
- [the differences](interop/cosmian-kms-5.31.0.md#the-differences): each
  one, the evidence, what the standard says and whose it is.
- [what to change, and where](interop/cosmian-kms-5.31.0.md#what-to-change-and-where):
  what the library could change for this server, and what to report instead.
- [every check](interop/cosmian-kms-5.31.0.md#every-check): what was sent
  and what came back. Generated.

To generate the first again (five minutes; 628 checks of the suite `kmip` and 25 of
`vendor` in each of six configurations), with the server in a container
([`verifications/servers/cosmian`](../verifications/servers/cosmian/README.md)); the
workflow `interop.yml` does the same every night, in the eight languages,
and fails if the summary is not the published one:

```bash
C=~/.cache/kmipkit-cosmian-certs
verifications/servers/cosmian/start.sh $C
cargo run -p kmipkit-verify -- --host 127.0.0.1 --server-name localhost \
    --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --https-port 9998 --transports ttlv-tls,ttlv-https,json-https --versions 2.0,2.1 \
    --server-settings --vendor cosmian --claims verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims \
    --name cosmian-kms-5.31.0 --output ~/.cache/verify
cargo xtask server-pages --report ~/.cache/verify/cosmian-kms-5.31.0-results.md
cargo xtask measured
```

The second command copies the tables and the checks into the page, and the third
takes from it what the server can make.

The same verification in C, [`verifications/runners/c`](../verifications/runners/c/README.md),
is how the C ABI is checked against a real server: `kmipkit-verify-c`
(built with `cargo build -p kmipkit-ffi -p kmipkit-agility-ffi && make -C verifications/runners/c`) takes
the same options and writes the same report. Against Eviden KMS 5.30.0
both gave the same numbers in each of the six configurations (of 3714
checks, 1834 passed the standard way and 801 more only the flexible way; with
the stricter checks of 2026-12-16, 1828 and 807; with those of envelope
encryption, 1844 and 815 of 3738; with those of 1.3.0, run in Rust and Python,
1880 and 833 of 3798; with that of the longest response, in the eight
languages, 1886 and 833 of 3804: over
JSON the library writes masks by name by default, which this server
refuses, and its profile writes numbers); the reports are the same line for
line, but for how some notes print a value.

The bindings are checked the same way: [`verifications/runners/java`](../verifications/runners/java/README.md),
[`verifications/runners/csharp`](../verifications/runners/csharp/README.md),
[`verifications/runners/cpp`](../verifications/runners/cpp/README.md),
[`verifications/runners/python`](../verifications/runners/python/README.md),
[`verifications/runners/go`](../verifications/runners/go/README.md) and
[`verifications/runners/node`](../verifications/runners/node/README.md) are the same battery
written with each binding, with the same options and report. The first reports
of the table above were made before C# and C++ had theirs, and none has that of
Node.js, which `interop.yml` compares with the rest every night. Against Eviden KMS
5.30.0, those of Java, Python and Go give the report of Rust and C in the six
configurations, and the text of the C report, notes included, but for the
values the server makes anew in each run (dates, random bytes).

### Utimaco ESKM 8.54.9

What it does differently is in [its page](interop/utimaco-eskm-8.54.9.md#the-differences), and
what the library does about it is one setting, in [its profile](interop/utimaco-eskm-8.54.9.md#its-profile),
and this:

| What the server does | What KMIPKit does | How to turn it on |
|---|---|---|
| *Sign* with the *Digital Signature Algorithm* RSASSA-PSS is refused, `NOT_SUPPORTED` ([E29](interop/utimaco-eskm-8.54.9.md#e29-the-salt-of-rsassa-pss-is-always-the-longest)). | PSS is asked for by its parts only (*Padding Method*, *Hashing Algorithm*, *Mask Generator*, *Salt Length*), which is as KMIP has it: [JWS](jwt.md), [platform keys](platform-keys.md) and the [PKCS#11 module](pkcs11.md). | none needed |
| Over KMIP 3.0, *Deactivate* is denied to every user; the same user may *Revoke* and *Destroy*, over 3.0 too: there a *Revoke* whose reason is not a compromise leaves the key *Deactivated*. `retire`, Terraform and the operator send *Deactivate* over 3.0, and fail ([E10](interop/utimaco-eskm-8.54.9.md#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied)). | The errors of the [Terraform provider](terraform.md#destroying) and of the [operator](kubernetes.md#build-and-test-it) name the setting to try. Neither changes the version by itself. | `kmip_version = "2.1"`; `kmipVersion: "2.1"` |

## Marking code written for a server

Code that exists only because a particular server (or device) behaves
differently from the specification carries a note **at the place where it
does so**, in this form:

```rust
// INTEROP
// Date:     2026-12-07
// Server:   Cosmian KMS 5.30.0
// Change:   what the code does that it would not do otherwise.
// Reason:   what the server does, as observed.
// Standard: what the specification or the Profiles say, with the section.
// Tested:   the test that fails without the change; docs/interop.md.
```

| Field | Content |
|---|---|
| `Date` | When the difference was observed, `YYYY-MM-DD`. |
| `Server` | Product and exact version. Several lines if several servers need the same change. |
| `Change` | The behaviour added, and what stays as the specification says. |
| `Reason` | What the server sent or refused. Facts, not guesses about why. |
| `Standard` | The rule the server departs from, with document and section, so that a reader can check it. |
| `Tested` | A test that runs without the server and reproduces what it does. |

Where what the code does for a server is a setting, the note is in the
server's profile instead ([profiles.md](profiles.md)): a row of
`profiles/<product>/profile.yaml` has the same fields (`date`, `change`,
`reason`, `standard`, and `evidence` for `Tested`; the server is the
profile's product and the row's versions; [the format](profiles/format.md)).
The code that applies the setting keeps a short note that points to it:

```rust
// INTEROP
// Setting:  `MaskNames::Number` (`mask_numbers`).
// Profile:  profiles/cosmian-kms/profile.yaml, row `mask_names`: its
//           Date, Server, Change, Reason, Standard and Tested.
```

Rules:

- The word `INTEROP` alone on the first line, so that
  `grep -rn "INTEROP" crates/` lists every accommodation in the code.
- Every note has a row in the table of its server
  ([Servers tested](#servers-tested)), and every row that
  says the library does something has a note, or a row in the server's
  profile.
- An accommodation must not change what is sent to servers that follow the
  specification in a way they could reject. If it would, it becomes an
  option instead of the default.
- When a server version stops needing a change, the note says so (a second
  `Date` line; in a profile, the row's `until`); the code is removed when no
  supported version needs it.
