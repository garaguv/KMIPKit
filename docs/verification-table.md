# What has passed against a real server

One row for each check of the [verification programs](../verifications/README.md), by its
suite, and one column for each language.

- ✅ The check passed, at some time, in the program of that language, against a KMS that is not ours. The
  last column says against which, and the last date it did: a green of long ago is one of long ago.
- ❌ No run that is kept shows it. It is red until a server answers what it has to: because no server that
  was tried does it, because nobody has run it in that language yet, or because that language has no such
  thing ([what each language has](languages.md)).

What it says, and what it does not:

- **A check that expects a refusal** (an old TLS, a key that was destroyed) passes when the server
  refuses as it must. Green is always *the check passed*.
- **It passed in some configuration**: a version of KMIP, a transport, an encoding. It may have needed the
  options that adapt the library to that server. Which ones, and what else that server does, is in
  [its page](interop/README.md).
- **The test server of this repository does not count**: it is ours.
- **`security` and `oasis` have a dash and not a mark**: what `security` finds in a product is told to its
  maker, and to nobody else, and of the cases of OASIS the page of each server says how many pass.
  Their checks are listed, and no result of them is kept.
- **Only the servers whose pages have every check already are here**: Eviden KMS (formerly Cosmian KMS), Utimaco
  ESKM, the laboratory server of PQCToday, PyKMIP, and keytend-kmip-server, a server for tests. What the
  programs find in another product is for its maker.
- **It is no comparison of products.** Each was tried in what it offers, on some day, with some
  settings.
- The suites `oasis`, `security`, `load` and `tools`, and the cases in files, are only in the program
  in Rust, which measures the server with them
  ([decision 0082](decisions/0082-the-verification-in-suites.md)).

`post-quantum` has no table of its own: its checks are of the other suites
([which](../verifications/README.md#the-suites)).

## How it is fed

A run against one of those servers adds what passed, in the languages it ran:

```bash
cargo xtask verify --keep --name cosmian-kms-5.31.0 \
    --host kms.example.com --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --suite all --vendor cosmian --transports ttlv-tls --output reports/
```

- `--name` is the product and its version, as in the page of the server. Another server is refused.
- What passed is kept in [`verifications/results/`](../verifications/results/),
  a file for each server, and this page is written from there. A green is never taken away while the
  check asks for the same; its date changes when it passes again.
- `cargo xtask verification-table --add reports/ --from "where they were run"` does the same with
  reports that are already there, one folder for each language. So do those of the workflow of every
  night, which keeps them for 30 days:
  `gh run download <run> --name interop-cosmian-kms-5.31.0 --dir reports`.
- What passed counts for a check only if the check is still the same: its name, and what it sends, which
  those files have beside the dates. If it asks for another thing now, `cargo xtask verification-table`
  takes away what it had, until it is run again.
- `cargo xtask verification-table --check`, in the continuous integration, fails if this page is not
  what those files say.

<!-- What follows is written by `cargo xtask verification-table`. -->

## The servers and the runs

| | Server | Date | KMIPKit | Languages | Where |
|---|---|---|---|---|---|
| C5.31 | [Eviden KMS (formerly Cosmian KMS) 5.31.0](interop/cosmian-kms-5.31.0.md) | 2026-12-28 | 1.5.0 | Rust, C, Java, C#, C++, Python, Go, Node.js | [a run of interop-published.yml](https://github.com/garaguv/KMIPKit/actions/runs/52200082398), with the published packages |
| C5.31 | [Eviden KMS (formerly Cosmian KMS) 5.31.0](interop/cosmian-kms-5.31.0.md) | 2026-12-28 | 1.5.0 | Rust, C, Java, C#, C++, Python, Go, Node.js | a machine of the project, with the sources |
| C5.31 | [Eviden KMS (formerly Cosmian KMS) 5.31.0](interop/cosmian-kms-5.31.0.md) | 2026-12-30 | 1.6.1 | Rust, C, Java, C#, C++, Python, Go, Node.js | a machine of the project, with the sources |
| K0.10 | [keytend-kmip-server 0.10.0-rc.1](interop/keytend-kmip-server-0.10.0-rc.1.md) | 2026-12-30 | 1.6.1 | Rust, C, Java, C#, C++, Python, Go, Node.js | a machine of the project, with the sources |
| P0.17 | [PQCToday KMIP server 0.17.0](interop/pqctoday-kmip-0.17.0.md) | 2026-12-28 | 1.5.0 | Rust, C, Java, C#, C++, Python, Go, Node.js | a machine of the project, with the sources |
| P0.17 | [PQCToday KMIP server 0.17.0](interop/pqctoday-kmip-0.17.0.md) | 2026-12-28 | 1.5.1 | Rust | a machine of the project, with the sources |
| P0.11 | [PyKMIP 0.11.0](interop/pykmip-0.11.0.md) | 2026-12-30 | 1.6.1 | Rust, C, Java, C#, C++, Python, Go, Node.js | a machine of the project, with the sources |
| U8.54 | [Utimaco ESKM 8.54.9](interop/utimaco-eskm-8.54.9.md) | 2026-12-16 | 0.4.0 | Rust, C, Java, C#, C++, Python, Go | a machine of the project, with the sources |
| U8.54 | [Utimaco ESKM 8.54.9](interop/utimaco-eskm-8.54.9.md) | 2026-12-17 | 1.0.0 | C++ | a machine of the project, with the sources |
| U8.54 | [Utimaco ESKM 8.54.9](interop/utimaco-eskm-8.54.9.md) | 2026-12-23 | 1.2.0 | Rust, Python | a machine of the project, with the sources |

## How many

| Suite | Checks | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `kmip` | 628 | 591 | 588 | 588 | 588 | 588 | 588 | 588 | 565 |
| `agility` | 27 | 25 | 24 | 24 | 24 | 24 | 25 | 24 | 23 |
| `data` | 20 | 20 | 19 | 19 | 19 | 20 | 20 | 20 | 19 |
| `signing` | 13 | 13 | 12 | 13 | 12 | 12 | 12 | 13 | 12 |
| `transfer` | 13 | 13 | 12 | 12 | 12 | 12 | 12 | 12 | 12 |
| `client` | 22 | 18 | 18 | 19 | 19 | 19 | 19 | 19 | 19 |
| `vendor` | 25 | 23 | 19 | 19 | 19 | 19 | 19 | 19 | 19 |
| `oasis` | 253 | — | — | — | — | — | — | — | — |
| `security` | 20 | — | — | — | — | — | — | — | — |
| `load` | 9 | 9 | — | — | — | — | — | — | — |
| `tools` | 21 | 19 | — | — | — | — | — | — | — |

## Suite `kmip`

### Operations by KMIP version

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Activate: a Pre-Active key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Add Attribute: a single-valued attribute not yet set | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Add Attribute: another instance of a multi-valued attribute | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Adjust Attribute: increment an Interval | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Archive: a key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Cancel: an unknown Asynchronous Correlation Value | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Certify: a public key, subject as KMIP attributes | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Certify: a PKCS#10 certificate request, signed by an issuer on the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| Certify: a PKCS#10 certificate request, signed by an authority of the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Check: Cryptographic Usage Mask | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Create: AES-256 symmetric key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Create Credential: a password | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28 |
| Create Credential: a device | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28 |
| Create Credential: a one time password (TOTP) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Create Credential: a hashed password | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Create Credential: a certificate | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Create Group: with a Name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28 |
| Create Key Pair: RSA-2048 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Create Split Key: a new key, XOR | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| Create Split Key: a new key, Polynomial Sharing GF(2^8) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| Create Split Key: a new key, Polynomial Sharing GF(2^16) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| Create Split Key: a new key, Polynomial Sharing Prime Field | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| Create Split Key: an existing key, XOR | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Create User: with a password | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28 |
| Deactivate: an Active key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| Decapsulate: ML-KEM-768 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| Decapsulate: RSA-2048, RSASVE | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Decrypt: AES-256-GCM, encrypted here | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Delegated Login: rights over one operation | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Delete Attribute: by Attribute Reference | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Delete Attribute: by Current Attribute | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Derive Key: PBKDF2 with HMAC-SHA256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Destroy: a Pre-Active key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Destroy: an Active key is refused | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Discover Versions: without a list | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Discover Versions: with the client's list | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Encapsulate: ML-KEM-768 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| Encapsulate: RSA-2048, RSASVE | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Encrypt: AES-256-GCM, IV from the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Export: a symmetric key with its attributes, as the library reads it | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Export: a symmetric key with its attributes, accepting a Text String as Short Unique Identifier | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Get: a Deactivated key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30 |
| Get: a Compromised key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Get: AES-256 symmetric key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Get Attribute List: a symmetric key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Get Attributes: named attributes | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Get Attributes: all attributes, as the library reads them | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Get Attributes: all attributes, accepting a Text String as Short Unique Identifier | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Get Constraints: with no constraints set by the client | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Get Usage Allocation: a key with Usage Limits | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Hash: SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Import: what Export returned, under a new identifier | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| Import: Replace Existing | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28 |
| Import: a Deactivated key of another server, with its dates | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python) |
| Interop: Begin | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Join Split Key: the threshold of the parts of an existing key, XOR | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Join Split Key: the threshold of the parts of an existing key, Polynomial Sharing GF(2^8) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Join Split Key: the threshold of the parts of an existing key, Polynomial Sharing GF(2^16) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Join Split Key: the threshold of the parts of an existing key, Polynomial Sharing Prime Field | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Locate: by Activation Date | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Alternative Name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Application Specific Information | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Comment | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Contact Information | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Cryptographic Parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Cryptographic Usage Mask | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Deactivation Date | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Description | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Extractable | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Link | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Name, beside a key without it | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30 |
| Locate: by NIST Key Type | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Object Group | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by PKCS#12 Friendly Name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Process Start Date | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Protect Stop Date | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Protection Level | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Protection Period | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Protection Storage Mask | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Locate: by Quantum Safe | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Locate: by Rotate Automatic | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Rotate Interval | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Rotate Name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Rotate Offset | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Sensitive | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by Usage Limits | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Locate: by Vendor Attribute | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | K0.10 2026-12-30 |
| Locate: by Name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by several attributes | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: Maximum Items and Offset Items | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: without Maximum Items: the server's own limit, and Offset Items past it | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate: by State | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Log: a message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Login: a ticket that authenticates later requests | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Logout: the ticket stops working | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| MAC: HMAC-SHA256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| MAC Verify: HMAC-SHA256, computed here | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Modify Attribute: a single-valued attribute | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Modify Attribute: one instance of a multi-valued attribute | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Notify: sent by the client | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Obliterate: a Pre-Active key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| Obtain Lease: a key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| PKCS#11: C_Initialize | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Ping: plain | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Poll: an unknown Asynchronous Correlation Value | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Process: an unknown Asynchronous Correlation Value | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Process: a pending Create | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Put: sent by the client | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query: operations, objects, server information | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query: Query Application Namespaces | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query: Query Extension List | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query: Query Extension Map | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30 |
| Query: Query Attestation Types | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query: Query RNGs | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query: Query Validations | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query: Query Profiles | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query: Query Capabilities | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query: Query Client Registration Methods | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query: Query Defaults Information | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query: Query Storage Protection Masks | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query: Query Credential Information | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query Asynchronous Requests: all requests | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query Asynchronous Requests: a pending Create is listed | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RNG Retrieve: 32 bytes | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RNG Seed: 32 bytes | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Re-Provision: never sent | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Re-certify: a certificate the server issued | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Re-key: an Active AES key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Re-key: with an Offset | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Re-key Key Pair: an Active RSA-2048 pair | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Recover: a key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Register: AES-256 symmetric key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Register: a key of another server, with its dates and an Alternative Name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python) |
| Revoke: Cessation of Operation | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Revoke: Key Compromise with a Compromise Occurrence Date | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Set Attribute: replace the value of an attribute | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Set Constraints: a constraint every object of this suite satisfies, then those of before | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Set Defaults: a default Cryptographic Length for symmetric keys | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Set Defaults: Query Defaults Information returns them | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Set Endpoint Role: the client asks to be the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| Sign: RSA-2048, RSASSA-PSS with SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Signature Verify: RSA-2048, RSASSA-PSS with SHA-256, signed here | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Validate: a certificate in the request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Validate: a certificate on the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |

### Messages: batches and the Asynchronous Indicator

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Batch: several operations in one message: Create, Create and Query | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Batch: ID Placeholder: written as the Unique Identifier Enumeration value ID Placeholder | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Batch: ID Placeholder: by leaving the Unique Identifier out | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Batch Error Continuation Option: Stop (and the default): no Batch Error Continuation Option | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Batch Error Continuation Option: Stop (and the default): Stop | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Batch Error Continuation Option: Continue: a failure in the middle | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Batch Error Continuation Option: Undo: a failure after a Create | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Asynchronous Indicator: Prohibited: on a Create | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Asynchronous Indicator: Optional: on a Create | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Asynchronous Indicator: Mandatory: on a Create | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Maximum Response Size: on a Query | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30 |
| Client Correlation Value: on a Query | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| Message Extension: not critical | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30 |
| Message Extension: critical | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30 |

### Connection: TLS and the network

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| TLS 1.2: nothing newer offered | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| TLS 1.3: nothing older accepted | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| TLS 1.3 with X25519MLKEM768: the hybrid post-quantum group alone | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28 |
| IPv6: an IPv6 address of the server | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |

### Managed objects

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Certificate: Register and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Certificate Request: Register and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Symmetric Key: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Symmetric Key: Register and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Public Key: Create Key Pair and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Public Key: Register and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Private Key: Create Key Pair and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Private Key: Register and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Split Key: Register and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Split Key: Get a part that Create Split Key made | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Secret Data: Register and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Secret Data: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Opaque Object: Register and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| PGP Key: Create, Get, and Register what Get returned | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| PGP Key: Register a key block made here | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| User: with a password | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28 |
| Group: with a Name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28 |
| Password Credential: a password | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28 |
| Device Credential: a device | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28 |
| One Time Password Credential: a one time password (TOTP) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Hashed Password Credential: a hashed password | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |

### Base objects

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Attribute: a vendor attribute, set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Credential: Username and Password in the request header | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30 |
| Credential: Device in the request header | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30 |
| Credential: none in the request header | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Credential: a ticket that authenticates later requests | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Key Block: AES-256 symmetric key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Key Value: AES-256 symmetric key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Key Wrapping Data: Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Key Wrapping Specification: Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Server Information: operations, objects, server information | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Extension Information: returned by Query Extension List | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Extension Information: returned by Query Extension Map | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| Data: AES-256-GCM, IV from the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Data Length: 32 bytes | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Signature Data: RSA-2048, RSASSA-PSS with SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| MAC Data: HMAC-SHA256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Nonce: IV/Counter/Nonce given by the client | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Correlation Value: Hash in three parts | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Correlation Value: MAC in three parts | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Correlation Value: Encrypt and Decrypt in parts (AES-256-CBC) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Init Indicator: Hash in three parts | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Init Indicator: MAC in three parts | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Init Indicator: Encrypt and Decrypt in parts (AES-256-CBC) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Final Indicator: Hash in three parts | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Final Indicator: MAC in three parts | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Final Indicator: Encrypt and Decrypt in parts (AES-256-CBC) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RNG Parameters: returned by Query RNGs | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Profile Information: returned by Query Profiles | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Validation Information: returned by Query Validations | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Capability Information: returned by Query Capabilities | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Authenticated Encryption Additional Data: AES-GCM with additional data | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30 |
| Authenticated Encryption Tag: AES-256-GCM, IV from the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |

### Transparent key structures

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Symmetric Key: Register in this structure, Get in it and in Raw | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Symmetric Key: Get a key the server generated | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| DSA Private Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| DSA Public Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Private Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Private Key: Get a key the server generated | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Public Key: Get a key the server generated | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Public Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| DH Private Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| DH Public Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| EC Private Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| EC Private Key: Get a key the server generated | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| EC Public Key: Get a key the server generated | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| EC Public Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |

### Key format types

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Symmetric Key: Raw: the default format of Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Symmetric Key: Raw: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Symmetric Key: Transparent Symmetric Key: Register in this structure, Get in it and in Raw | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Symmetric Key: Transparent Symmetric Key: Get a key the server generated | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Symmetric Key: Opaque: Get asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Secret Data: Raw: the default format of Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Secret Data: Opaque: Register in the format and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Private Key: PKCS#1: the default format of Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| RSA Private Key: PKCS#1: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Private Key: PKCS#1: Register in the format and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Private Key: PKCS#8: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Private Key: PKCS#8: Register in the format and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Private Key: Transparent RSA Private Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Private Key: Transparent RSA Private Key: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Public Key: PKCS#1: the default format of Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| RSA Public Key: PKCS#1: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Public Key: PKCS#1: Register in the format and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30 |
| RSA Public Key: PKCS#8: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Public Key: PKCS#8: Register in the format and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28 |
| RSA Public Key: Transparent RSA Public Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| RSA Public Key: Transparent RSA Public Key: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Public Key: X.509: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA Public Key: X.509: Register in the format and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30 |
| EC Private Key: Transparent EC Private Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| EC Private Key: Transparent EC Private Key: the default format of Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| EC Private Key: Transparent EC Private Key: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| EC Private Key: PKCS#8: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| EC Private Key: PKCS#8: Register in the format and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| EC Private Key: ECPrivateKey: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| EC Private Key: ECPrivateKey: Register in the format and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| EC Public Key: Transparent EC Public Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| EC Public Key: Transparent EC Public Key: the default format of Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| EC Public Key: Transparent EC Public Key: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| EC Public Key: PKCS#8: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| EC Public Key: PKCS#8: Register in the format and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28 |
| EC Public Key: X.509: Get and Export asking for the format | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| EC Public Key: X.509: Register in the format and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30 |
| DSA Private Key: Transparent DSA Private Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| DSA Public Key: Transparent DSA Public Key: Register in this structure and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Certificate: X.509: Register and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Certificate: X.509: Signature Verify with a registered certificate | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Certificate Request: PKCS#10: Register and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Private Key: PKCS#12: Import an archive with a key and its certificate | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| ML-KEM Private Key: Seed Private Key: generated by the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| ML-KEM Private Key: Seed Private Key: registered | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| ML-KEM Private Key: PKCS#8: generated by the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| ML-KEM Private Key: PKCS#8: registered | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| ML-KEM Public Key: X.509: generated by the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| ML-KEM Public Key: X.509: registered | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| ML-DSA Private Key: Seed Private Key: generated by the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| ML-DSA Private Key: Seed Private Key: registered | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| ML-DSA Private Key: PKCS#8: generated by the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| ML-DSA Private Key: PKCS#8: registered | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| ML-DSA Public Key: X.509: generated by the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| ML-DSA Public Key: X.509: registered | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Key Compression Type: EC Public Key Type Uncompressed: Get asking for it | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Key Compression Type: EC Public Key Type X9.62 Compressed Prime: Get asking for it | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |

### Algorithms: symmetric key generation (Create)

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| AES-128: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-192: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-256: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-512 (for XTS): Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.11 2026-12-30 |
| ChaCha20-256: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| ChaCha20-Poly1305-256: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HMAC-SHA1: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HMAC-SHA224: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA256: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA384: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA512: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA3-256: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA3-512: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| 3DES-168: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Camellia-256: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.11 2026-12-30 |
| ARIA-256: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| SM4-128: Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Twofish-256: Create and Get | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Secret Data (Create): Create and Get | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |

### Algorithms: key pairs (Create Key Pair)

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| RSA-1024: RSA | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| RSA-2048: RSA | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA-3072: RSA | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA-4096: RSA | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| EC P-192: EC | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| EC P-224: EC | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| EC P-256: EC | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| EC P-256: ECDSA | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| EC P-256: ECDH | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| EC P-256: EC, the curve implied by the length | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| EC P-384: EC | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| EC P-521: EC | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| EC secp256k1: EC | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| EC brainpoolP256r1: EC | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| X25519: ECDH with CURVE25519 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28 |
| X25519: EC with CURVE25519 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| X448: ECDH with CURVE448 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28 |
| Ed25519: Cryptographic Algorithm Ed25519 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28 |
| Ed25519: Cryptographic Algorithm Ed25519 with CURVE25519 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28 |
| Ed448: Cryptographic Algorithm Ed448 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28 |
| DSA-2048: DSA | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| DH-2048: DH | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| ML-KEM-512: by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-KEM-512: by the KMIP 3.0 value, in this version's message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-KEM-768: by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-KEM-768: by the KMIP 3.0 value, in this version's message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-KEM-1024: by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-KEM-1024: by the KMIP 3.0 value, in this version's message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-DSA-44: by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-DSA-44: by the KMIP 3.0 value, in this version's message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-DSA-65: by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-DSA-65: by the KMIP 3.0 value, in this version's message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-DSA-87: by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-DSA-87: by the KMIP 3.0 value, in this version's message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| SLH-DSA-SHA2-128s: by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| SLH-DSA-SHA2-128s: by the KMIP 3.0 value, in this version's message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |

### Algorithms and modes: Encrypt and Decrypt

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| AES-GCM: AES-256, without Tag Length | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30 |
| AES-GCM: AES-128 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-GCM: AES-192 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-GCM: AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-CBC (PKCS#5 padding): AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-CBC (PKCS#5 padding): AES-128 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-CBC (PKCS#5 padding): AES-256, no Padding Method: the server pads (the standard gives no default) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-CBC (no padding): AES-256, Padding Method None | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-ECB: AES-256, Padding Method None | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-ECB: AES-256, PKCS5 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-CTR: AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-CFB: AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.11 2026-12-30 |
| AES-OFB: AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30 |
| AES-CCM: AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28 |
| AES-XTS: a 512-bit key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| AES-XTS: a 256-bit key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| AES Key Wrap (RFC 3394) as a mode of Encrypt: AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt: AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| ChaCha20-Poly1305: a ChaCha20-Poly1305 key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| ChaCha20-Poly1305: a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| ChaCha20: a 12-byte nonce (RFC 8439) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| ChaCha20: an 8-byte nonce (the original ChaCha20) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| 3DES-CBC: a 192-bit key, PKCS5 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| RSA-OAEP: Hashing Algorithm SHA-1 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA-OAEP: Hashing Algorithm SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA-OAEP: Hashing Algorithm SHA-384 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA-OAEP: Hashing Algorithm SHA-512 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA-OAEP: SHA-256, without Mask Generator Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| RSA PKCS#1 v1.5: Padding Method PKCS1 v1.5 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |

### Algorithms: Sign and Signature Verify

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSASSA-PSS, SHA-256: Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| RSASSA-PSS, SHA-256: without Mask Generator Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| RSASSA-PSS, SHA-384: Padding Method PSS and Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSASSA-PSS, SHA-512: Padding Method PSS and Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA PKCS#1 v1.5, SHA-1: Padding Method PKCS1 v1.5 and Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.11 2026-12-30 |
| RSA PKCS#1 v1.5, SHA-256: Padding Method PKCS1 v1.5 and Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA PKCS#1 v1.5, SHA-256: Digital Signature Algorithm SHA-256 with RSA Encryption | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA PKCS#1 v1.5, SHA-384: Padding Method PKCS1 v1.5 and Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA PKCS#1 v1.5, SHA-384: Digital Signature Algorithm SHA-384 with RSA Encryption | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA PKCS#1 v1.5, SHA-512: Padding Method PKCS1 v1.5 and Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RSA PKCS#1 v1.5, SHA-512: Digital Signature Algorithm SHA-512 with RSA Encryption | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| ECDSA P-256, SHA-256: Digital Signature Algorithm ECDSA with SHA256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| ECDSA P-256, SHA-256: no Cryptographic Parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| ECDSA P-384, SHA-384: Cryptographic Algorithm ECDSA and Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| ECDSA P-384, SHA-384: Digital Signature Algorithm ECDSA with SHA384 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| ECDSA P-521, SHA-512: Cryptographic Algorithm ECDSA and Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| ECDSA P-521, SHA-512: Digital Signature Algorithm ECDSA with SHA512 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| ECDSA secp256k1, SHA-256: Cryptographic Algorithm ECDSA and Hashing Algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Ed25519: a pair the server generates | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28 |
| Ed448: a pair the server generates | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28 |
| Digested Data (RSASSA-PSS, SHA-256): the digest computed here | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Digested Data (RSA PKCS#1 v1.5, SHA-256): the digest computed here | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Digested Data (ECDSA P-256, SHA-256): the digest computed here | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| ML-DSA-65: by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-DSA-65: by the KMIP 3.0 value, in this version's message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| ML-DSA-65: with a Context String | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| SLH-DSA-SHA2-128s: by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| SLH-DSA-SHA2-128s: by the KMIP 3.0 value, in this version's message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |

### Algorithms: MAC and MAC Verify

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| HMAC-MD5: Cryptographic Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| HMAC-MD5: no Cryptographic Parameters: the key's algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| HMAC-MD5: Hashing Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| HMAC-SHA1: Cryptographic Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HMAC-SHA1: no Cryptographic Parameters: the key's algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HMAC-SHA1: Hashing Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HMAC-SHA224: Cryptographic Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA224: no Cryptographic Parameters: the key's algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HMAC-SHA224: Hashing Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HMAC-SHA256: Cryptographic Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA256: no Cryptographic Parameters: the key's algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| HMAC-SHA256: Hashing Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| HMAC-SHA384: Cryptographic Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA384: no Cryptographic Parameters: the key's algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| HMAC-SHA384: Hashing Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| HMAC-SHA512: Cryptographic Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA512: no Cryptographic Parameters: the key's algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| HMAC-SHA512: Hashing Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| HMAC-SHA3-224: Cryptographic Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA3-224: no Cryptographic Parameters: the key's algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HMAC-SHA3-224: Hashing Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HMAC-SHA3-256: Cryptographic Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA3-256: no Cryptographic Parameters: the key's algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| HMAC-SHA3-256: Hashing Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| HMAC-SHA3-384: Cryptographic Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA3-384: no Cryptographic Parameters: the key's algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HMAC-SHA3-384: Hashing Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HMAC-SHA3-512: Cryptographic Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC-SHA3-512: no Cryptographic Parameters: the key's algorithm | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| HMAC-SHA3-512: Hashing Algorithm in the parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| AES-CMAC: AES-128 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| AES-CMAC: AES-192 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| AES-CMAC: AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |

### Algorithms: Hash

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| MD5: one request | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| SHA-1: one request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| SHA-224: one request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| SHA-256: one request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| SHA-384: one request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| SHA-512: one request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| SHA-512/224: one request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| SHA-512/256: one request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| SHA3-224: one request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| SHA3-256: one request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| SHA3-384: one request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| SHA3-512: one request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| RIPEMD-160: one request | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |

### Algorithms: Derive Key

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| PBKDF2, SHA-1: from Secret Data, 1000 iterations | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| PBKDF2, SHA-256: from Secret Data, 1000 iterations | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| PBKDF2, SHA-512: from Secret Data, 1000 iterations | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HKDF, SHA-256: with Salt and Derivation Data as info | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HKDF, SHA-512: with Salt and Derivation Data as info | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| HASH, SHA-256: the hash of the base key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| HMAC, SHA-256: HMAC of the Derivation Data under the base key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| ENCRYPT: from an AES-256 key | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| NIST 800-108-C: from an AES-256 key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.11 2026-12-30 |
| NIST 800-108-F: from an AES-256 key | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| NIST 800-108-DPI: from an AES-256 key | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Asymmetric Key: key agreement between two X25519 pairs, from both sides | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| AWS Signature Version 4: from an AES-256 key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |

### Algorithms: key wrapping (Get, Export, Register, Import)

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| AES Key Wrap (RFC 3394): Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| AES Key Wrap (RFC 3394): Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| AES Key Wrap (RFC 3394): Register a key wrapped with OpenSSL; Get it unwrapped and as registered | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| AES Key Wrap (RFC 3394): Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES Key Wrap with Padding (RFC 5649): Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| AES Key Wrap with Padding (RFC 5649): Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| AES Key Wrap with Padding (RFC 5649): Register a key wrapped with OpenSSL; Get it unwrapped and as registered | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| AES Key Wrap with Padding (RFC 5649): Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| AES-GCM: Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| AES-GCM: Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| AES-GCM: Register a key wrapped with OpenSSL; Get it unwrapped and as registered | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| AES-GCM: Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| RSA-OAEP: Get wrapped (SHA-1); unwrap with OpenSSL | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| RSA-OAEP: Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| RSA PKCS#1 v1.5: Get wrapped (Padding Method PKCS1 v1.5); unwrap with OpenSSL | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| Wrapped for a cloud (RSA-OAEP, then RFC 5649): a private key, PKCS#8; unwrap with OpenSSL | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Encoding Option: TTLV Encoding: Get wrapped, Encoding Option TTLV Encoding | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Encoding Option: TTLV Encoding: Get wrapped with no Encoding Option (the standard's default is TTLV Encoding) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Wrapping Method: MAC/sign: Get with a MAC over the key | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |

### Attributes

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Activation Date: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Activation Date: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Activation Date: set by the server: Activation Date after Create (AES-256); Activate | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Activation Date: a date in the past at Create makes the key Active | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Alternative Name: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Alternative Name: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Always Sensitive: set by the server: Always Sensitive after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Always Sensitive: true for a key created sensitive | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Application Specific Information: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Application Specific Information: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Archive Date: set by the server: Archive Date after Archive | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Certificate Attributes: set by the server: Certificate Subject CN after Register (Certificate, X.509, self-signed here) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Certificate Attributes: set by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Certificate Attributes: set by the server: Certificate Subject CN after Certify (a certificate the server issues) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Certificate Length: set by the server: Certificate Length after Register (Certificate, X.509, self-signed here) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Certificate Length: set by the server: Certificate Length after Certify (a certificate the server issues) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Certificate Type: set by the server: Certificate Type after Certify (a certificate the server issues) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Certificate Type: set by the server: Certificate Type after Register (Certificate, X.509, self-signed here) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Certify Counter: 0 for a key never used | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Comment: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Comment: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Compromise Date: set by the server: Compromise Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Compromise Occurrence Date: set by the server: Compromise Occurrence Date after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Contact Information: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Contact Information: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Credential Link: set by the client when a user is created | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Cryptographic Algorithm: set by the server: Cryptographic Algorithm after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Cryptographic Domain Parameters: set by the server: Cryptographic Domain Parameters after Create Key Pair (EC, P-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Cryptographic Length: set by the server: Cryptographic Length after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Cryptographic Parameters: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Cryptographic Parameters: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Cryptographic Usage Mask: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Deactivation Date: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Deactivation Date: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Deactivation Date: set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Deactivation Reason: set by the server: the one Deactivate gave | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Decrypt Counter: 0 for a key never used | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Description: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Description: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Destroy Date: set by the server: Destroy Date after Create (AES-256); Activate; Revoke; Destroy | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Digest: set by the server: Digest after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Digest: of the Key Material: AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| Digest: of the Key Material: RSA-2048, the private key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Digest: of the Key Material: RSA-2048, the public key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Digest: of the Key Material: EC P-256, the private key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Digest: of the Key Material: EC P-256, the public key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Digital Signature Algorithm: set by the server: Digital Signature Algorithm after Certify (a certificate the server issues) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Digital Signature Algorithm: set by the server: Digital Signature Algorithm after Register (Certificate, X.509, self-signed here) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Encrypt Counter: goes up with each Encrypt | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Extractable: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Extractable: set by the server: Extractable after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Extractable: a key that is not extractable is not returned | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Fresh: set by the server: Fresh after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Fresh: false once the key has been returned | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Group Link: set by the client when a key is created | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28 |
| Initial Date: set by the server: Initial Date after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Key Format Type: set by the server: Key Format Type after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Key Value Location: set by the server: Key Value Location after Register (AES-256 key without its Key Value, with a Key Value Location) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Key Value Present: set by the server: Key Value Present after Register (AES-256 key without its Key Value, with a Key Value Location) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Last Change Date: set by the server: Last Change Date after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Lease Time: set by the server: Lease Time after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Link: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Link: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Link: set by the server: Link after Certify (of a public key the server holds) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| Link: set by the server: Link after Create Key Pair (EC, P-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Name: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Name: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Never Extractable: set by the server: Never Extractable after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Never Extractable: true for a key created not extractable | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| NIST Key Type: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| NIST Security Category: 3, for ML-DSA-65 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Object Class: User, for a key created without it | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Object Group: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Object Group: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Object Type: set by the server: Object Type after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Opaque Data Type: set by the server: Opaque Data Type after Register (Opaque Object) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Original Creation Date: set by the server: Original Creation Date after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| PKCS#12 Friendly Name: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| PKCS#12 Friendly Name: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Process Start Date: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Process Start Date: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Protect Stop Date: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Protect Stop Date: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Protection Level: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Protection Level: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Protection Period: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Protection Period: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Protection Storage Mask: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |
| Quantum Safe: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Quantum Safe: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Random Number Generator: set by the server: Random Number Generator after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Revocation Reason: set by the server: Revocation Reason after Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Rotate Automatic: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Rotate Date: set by the server: Rotate Date after Create (AES-256); Activate; Re-key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| Rotate Generation: set by the server: Rotate Generation after Create (AES-256); Activate; Re-key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| Rotate Interval: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Rotate Interval: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Rotate Latest: set by the server: Rotate Latest after Create (AES-256); Activate; Re-key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| Rotate Latest: not true on the key that was replaced | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 |
| Rotate Name: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Rotate Name: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Rotate Name: written as a Text String, as KMIP 3.0 writes it | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Rotate Offset: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Rotate Offset: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Sensitive: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Sensitive: set on an existing object and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Sensitive: set by the server: Sensitive after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Sensitive: a sensitive key is not returned in the clear | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Short Unique Identifier: set by the server, as the library reads it | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Short Unique Identifier: set by the server, accepting a Text String where the standard has a Byte String | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Sign Counter: goes up with each Sign | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Signature Verify Counter: goes up with each Signature Verify | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| State: set by the server: State after Create (AES-256); Activate | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| State: set by the server: State after Create (AES-256); Activate; Revoke; Destroy | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Unique Identifier: set by the server: Unique Identifier after Create (AES-256) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Usage Limits: set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Usage Limits: the count goes down with use | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Vendor Attribute: set with Create and read back | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Vendor Attribute: set on an existing object and read back | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Vendor Attribute: a vendor attribute, set with Create and read back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| X.509 Certificate Identifier: set by the server: X.509 Certificate Identifier after Certify (a certificate the server issues) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| X.509 Certificate Identifier: set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| X.509 Certificate Issuer: set by the server: X.509 Certificate Issuer after Certify (a certificate the server issues) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| X.509 Certificate Issuer: set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| X.509 Certificate Subject: set by the server: X.509 Certificate Subject after Certify (a certificate the server issues) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| X.509 Certificate Subject: set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |

### What each KMIP version defines

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Query Operations: only operations of the version: the answer in this version | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Query Objects: only object types of the version: the answer in this version | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Get Attributes: every attribute as the version defines it: all those of a symmetric key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Links: Link (2.0, 2.1), an attribute for each type (3.0): between the keys of a pair | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Groups: Object Group (2.0, 2.1), Group Link (3.0): Locate finds the objects of a group | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30 |
| Unique Identifier: a Name Reference (3.0): Get of an object by its Name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 |

### Changing keys and algorithms: what the server does by itself

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Re-key: the Name moves to the new key: an Active AES key with a Name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Re-key: the old key still decrypts: what it encrypted before | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Re-key: a new Cryptographic Length: AES-128 to AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| Locate by Name and State: the key in use after Re-key: Name and State Active | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Locate by Rotate Name and Rotate Latest: after Re-key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Batch: Decrypt with Ephemeral, then Encrypt of its output: from one AES key to another | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Replacement links written by the client: Replacement Object and Replaced Object | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Rotate Automatic: a short interval rotates the key: Rotate Interval of 3 seconds, 4 seconds later | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Quantum Safe: AES-128 for 13 years is refused (QS-M-2): Protection Level High, Protection Period 409968000 seconds, Quantum Safe true | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Opaque Object: Last Change Date follows a change: a Name added | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Protect Stop Date: past it, Encrypt is refused: 5 seconds after Create, 7 seconds later | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Set Constraints: a Create outside them is refused: symmetric keys of 256 bits only | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Application Specific Information: two instances in one Create: two namespaces | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Application Specific Information: 1024 characters of Application Data: a JSON text of 1024 characters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Application Specific Information: in the common attributes of Create Key Pair: RSA-2048 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Application Specific Information: kept by Register: an AES-256 key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; P0.11 2026-12-30; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Application Specific Information: Re-key gives it to the new key: an Active AES key with one | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |

## Suite `agility`

### Crypto-agility: what recipes make and rules refuse

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Policy: a key by recipe: AES-256, named by the program | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: a key pair by recipe: RSA-2048, each key with its Name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust); U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: whether the server can make its keys: what the check says, and what the server does | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust); U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: what a rule refuses is not sent: an AES-128 key, where the policy asks for 256 bits | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust); U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: a field a rule fills in: Contact Information | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: warn mode sends and reports: a field it would fill in | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: the mark of the policies in a key: Application Specific Information | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |

### Crypto-agility: rotating keys

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Policy: a key rotated by its name: AES-256, with what the old key encrypted | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: a key pair rotated by its name: RSA-2048 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: a key that is not due is not rotated: just made, with rotate_every 90 days | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: a key rotated over the asynchronous pool: AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28 |

### Crypto-agility: moving to another algorithm

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Policy: a key migrated to what the recipe says now: AES-128 to AES-256, with what the old key encrypted | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: data encrypted again inside the server: in one batch, without giving the plaintext | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: data encrypted again through the program: the plaintext comes and goes back | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: two signatures of a document: RSA-2048 and RSA-3072, PSS with SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Policy: two signatures, one of them post-quantum: RSA-2048 (PSS with SHA-256) and ML-DSA-65 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | K0.10 2026-12-30 (Rust); P0.17 2026-12-28 |

### Crypto-agility: the inventory

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Policy: the inventory: a key made under the policy, and one the policy would refuse today; whether each resists a quantum computer; the inventory as CSV and as a CBOM | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python) |
| Inventory: without policies, with the certificates: a key and a certificate, in one CBOM | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |

### Crypto-agility: certificates

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Certificates: the one that ends soon: of 30 days, asked for those that end within 60 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.11 2026-12-30 (Rust); U8.54 2026-12-23 (Rust, Python) |
| Certificates: one issued again: a certificate the server issued | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ | U8.54 2026-12-23 |
| Certificates: one of the authority of --issuer: of a PKCS#10 request made here | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |

### Crypto-agility: where policies are kept

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Policy: a new version while the program runs: from a folder | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; U8.54 2026-12-23 (Rust, Python), 2026-12-17 (C++), 2026-12-16 (C, Java, C#, Go) |
| Store: a policy kept in the KMS, and its new version: an Opaque Object, found by its Name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Store: signed policies only: a folder; one changed without the key, and an older one, are refused | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28 |
| Store: the policies of --policy are signed: with a key of --policy-signers | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |

### Crypto-agility: the central server

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Central: a policy and its new version reach the program: a central server on this machine, which pushes the version | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28 |
| Central: what the KMS of a program can make: asked by a central server on this machine | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |

## Suite `data`

### Data: envelope encryption

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Envelope: seal and open: an Active AES-256 key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust); U8.54 2026-12-23 (Rust, Python) |
| Envelope: a changed byte or another context is refused: an Active AES-256 key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust); U8.54 2026-12-23 (Rust, Python) |
| Envelope: rewrap to another key: two Active AES-256 keys | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust); U8.54 2026-12-23 (Rust, Python) |
| Envelope: rewrap of files, resumable: three files sealed with one Active AES-256 key, moved to another | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust); U8.54 2026-12-23 (Rust, Python) |
| Envelope: the two suites: an Active AES-256 key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Envelope: a data key used again: 5 messages with one data key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Envelope: streams read in pieces: the 11 sizes of the common test | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Envelope: a writer that takes a part each time: 100000 bytes, 1000 at most each time | ✅ | ❌ | ❌ | ❌ | ✅ | ✅ | ✅ | ❌ | C5.31 2026-12-30 (Rust), 2026-12-28 (C++, Python, Go); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Envelope: a writer that fails: after 1000 bytes of 100000 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Envelope: a reader that fails: after 1000 bytes | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Envelope: a large file: of --file-size bytes | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Envelope: the same file twice in a rewrap: with a file that is no sealed data, twice | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Envelope: data keys forgotten in the middle of a stream: a writer that forgets them each time | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |

### Data: encrypted columns

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Columns: a value opens in its column and in no other: a text in users.iban | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Columns: values moved to another KMS key: a value of the old key, and one of the new | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |

### Data: the blind index

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Blind index: a new key, opened twice: the bytes 61 00 ff, and 61 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Blind index: its key moved to another KMS key: the fingerprints do not change | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |

### Data: secrets of a configuration

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Secrets: one by its Name: a password | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Secrets: one by its identifier: a password | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Secrets: a revoked one is refused: a password | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |

## Suite `signing`

### Signing: tokens

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| JWS: RS256: a pair the server generates | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.11 2026-12-30 (Rust) |
| JWS: PS256: a pair the server generates | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| JWS: ES256: a pair the server generates | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| JWS: EdDSA (Ed25519): a pair the server generates | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); P0.17 2026-12-28 |
| JWK Set: the old key and the new one after a change: two pairs of P-256, ES256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |

### Signing: a key of the KMS as a private key of the platform

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Platform key: RSA, PKCS#1 v1.5 and PSS: a message, with SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Platform key: RSA, PKCS#1 v1.5 and PSS: a digest made here, of SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Platform key: EC P-256: a message, with SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Platform key: EC P-256: a digest made here, of SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Platform key: Ed25519: a message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); P0.17 2026-12-28 |
| Platform key: decrypts RSA-OAEP: SHA-256, of what OpenSSL encrypted here with the public key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Platform key: a certificate request: PKCS#10 of a P-256 key, with SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Platform key: a TLS server: TLS 1.3 on this machine, with a P-256 key | ✅ | ❌ | ✅ | ❌ | ❌ | ❌ | ✅ | ❌ | C5.31 2026-12-30 (Rust), 2026-12-28 (Java, Go); K0.10 2026-12-30 (Rust) |

## Suite `transfer`

### Transfer: a key for a cloud

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Cloud: an AES key for AWS: AES-256, RSA-OAEP with SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Cloud: a private key for AWS: RSA-2048, RSA AES key wrap with SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Cloud: a private key for AWS: EC P-256, RSA AES key wrap with SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Cloud: a private key for Azure: RSA-2048, RSA AES key wrap with SHA-1 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Cloud: a private key for Azure: EC P-256, RSA AES key wrap with SHA-1 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Cloud: an AES key for Google: AES-256, RSA-OAEP with SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Cloud: a private key for Google: RSA-2048, RSA AES key wrap with SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Cloud: a private key for Google: EC P-256, RSA AES key wrap with SHA-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |

### Transfer: keys to another server

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Transfer: a key, within the server: AES-256, in clear, with Register | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Transfer: a rehearsal writes nothing: AES-256, within the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Transfer: a key, a pair and a secret to another server: AES-256, a pair of P-256 and a password, in clear, and used in both | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | C5.31 2026-12-30; K0.10 2026-12-30 |
| Transfer: a second run makes nothing again: AES-256, in clear, with the same journal | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |
| Transfer: a key that goes wrapped: AES-256, with an AES-256 key that both servers have | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust) |

## Suite `client`

### Client: the pool

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Pool: shared by threads: --concurrency threads over 2 connections, 3 keys each | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Pool: closed with a client lent: a pool of 2 connections | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |

### Client: the asynchronous pool

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Asynchronous pool: many calls at once: --concurrency calls over 2 connections | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Asynchronous pool: one client kept for several calls: a key made, read and destroyed | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |

### Client: cancelling

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Cancel: the pool goes on after it: 3 of 6 requests over 1 connection | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |

### Client: batches

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Batch: each request has its answer: two keys of other lengths and, between them, an object that is not there | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |

### Client: a connection that is lost

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Retry: a connection that was closed is opened again: closed by the other end between two requests | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.11 2026-12-30 (Rust) |
| Retry: a Get whose answer was lost is sent again: closed once the server has answered | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.11 2026-12-30 (Rust) |
| Retry: a Create that may have arrived is not sent again: closed when it is sent, before the server has it | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.11 2026-12-30 (Rust) |

### Client: hooks, events and the log

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Hook: refuses a request: every Destroy | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Hook: fills a field: a Name in every Create | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Telemetry: an event for each call: 4 calls, one of them refused | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Log: no secret in it: a password registered and read, with everything logged | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |

### Client: errors

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Error: what the server refuses: an object that is not there | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Error: what was closed: a client, a pool, an asynchronous pool and an envelope, closed twice | ❌ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-28; P0.17 2026-12-28 |

### Client: calls written by the program

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Call: what is shown is what is sent: a Create | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Call: a message already encoded: written by the program in TTLV | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Call: the answer as the server wrote it: the payload of a Get Attributes | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |
| Call: an object retired: an Active key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js); K0.10 2026-12-30 (Rust); P0.17 2026-12-28; P0.11 2026-12-30 (Rust) |

### Client: requests of the server

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Listener: a Notify or a Put of the server: at --listen, 30 seconds after a key changes | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |

### Client: the profile of the server

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Profile: the one that fits: by what the server says it is | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| Profile: a key with it: a key made, read and destroyed | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |

## Suite `vendor`

### What Cosmian KMS adds to KMIP

| Check | Rust | C | Java | C# | C++ | Python | Go | Node.js | Last passed |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|---|
| Certify: the subject in its Certificate Attributes: a public key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Vendor Attribute: requested_validity_days: 7 days | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Vendor Attribute: x509-extension: Basic Constraints | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Import: a PKCS#12 with its password in the link: an EC P-256 key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Vendor Attribute: tag: set, read and located by | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Vendor Attribute: tag: deleted | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Opaque Data Type: Vendor: 100 bytes | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Recommended Curve: Curve Ed25519 and Curve Ed448: Ed25519 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Recommended Curve: Curve Ed25519 and Curve Ed448: Ed448 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| AES-GCM-SIV: AES-256, Cosmian's Block Cipher Mode 0x80000002 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| AES-GMAC, the IV before the tag: AES-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| RSA-OAEP with AES-128-GCM (hybrid): an RSA key, Cryptographic Algorithm AES | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |  |
| ECIES (NIST curves): P-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| ECIES (NIST curves): P-384 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| ECIES (NIST curves): P-521 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| ECIES (NIST curves): Get wrapped with a P-256 public key; Import it back with the private key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Salsa sealed box (X25519): an X25519 pair | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Salsa sealed box (X25519): Get wrapped with a X25519 public key; Import it back with the private key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Key wrapping: AES-GCM, the IV inside the wrapped key: Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | C5.31 2026-12-30 |
| Key wrapping: AES-GCM, the IV inside the wrapped key: Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | C5.31 2026-12-30 |
| Key wrapping: AES-GCM, the IV inside the wrapped key: Register a key wrapped with OpenSSL; Get it unwrapped and as registered | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Key wrapping: AES-GCM, the IV inside the wrapped key: Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | C5.31 2026-12-30 (Rust), 2026-12-28 (C, Java, C#, C++, Python, Go, Node.js) |
| Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP): Get wrapped (Padding Method None, SHA-256); unwrap with OpenSSL | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | C5.31 2026-12-30 |

### The cases in files

| Check | Rust | Last passed |
|---|:-:|---|
| Those of the product: AES-GCM-SIV-1 | ✅ | C5.31 2026-12-30 |
| Those of --vendor-cases: DESTROYED-1 | ❌ |  |

## Suite `oasis`

### OASIS: the cases of each profile

| Check | Rust | Last passed |
|---|:-:|---|
| BL-M: Baseline: BL-M-1 | — | not published |
| BL-M: Baseline: BL-M-2 | — | not published |
| BL-M: Baseline: BL-M-3 | — | not published |
| BL-M: Baseline: BL-M-4 | — | not published |
| BL-M: Baseline: BL-M-5 | — | not published |
| BL-M: Baseline: BL-M-6 | — | not published |
| BL-M: Baseline: BL-M-7 | — | not published |
| BL-M: Baseline: BL-M-8 | — | not published |
| BL-M: Baseline: BL-M-9 | — | not published |
| BL-M: Baseline: BL-M-10 | — | not published |
| BL-M: Baseline: BL-M-11 | — | not published |
| BL-M: Baseline: BL-M-12 | — | not published |
| BL-M: Baseline: BL-M-13 | — | not published |
| BL-M: Baseline: BL-M-14 | — | not published |
| BL-M: Baseline: BL-M-15 | — | not published |
| BL-M: Baseline: BL-M-16 | — | not published |
| BL-M: Baseline: BL-M-17 | — | not published |
| BL-M: Baseline: BL-M-18 | — | not published |
| BL-M: Baseline: BL-M-19 | — | not published |
| BL-M: Baseline: BL-M-20 | — | not published |
| BL-M: Baseline: BL-M-21 | — | not published |
| MSGENC-HTTPS-M: HTTPS: MSGENC-HTTPS-M-1 | — | not published |
| MSGENC-XML-M: XML: MSGENC-XML-M-1 | — | not published |
| MSGENC-JSON-M: JSON: MSGENC-JSON-M-1 | — | not published |
| SKLC-M: Symmetric Key Lifecycle: SKLC-M-1 | — | not published |
| SKLC-M: Symmetric Key Lifecycle: SKLC-M-2 | — | not published |
| SKLC-M: Symmetric Key Lifecycle: SKLC-M-3 | — | not published |
| SKLC-O: Symmetric Key Lifecycle, the optional cases: SKLC-O-1 | — | not published |
| SKFF-M: Symmetric Key Foundry: SKFF-M-1 | — | not published |
| SKFF-M: Symmetric Key Foundry: SKFF-M-2 | — | not published |
| SKFF-M: Symmetric Key Foundry: SKFF-M-3 | — | not published |
| SKFF-M: Symmetric Key Foundry: SKFF-M-4 | — | not published |
| SKFF-M: Symmetric Key Foundry: SKFF-M-5 | — | not published |
| SKFF-M: Symmetric Key Foundry: SKFF-M-6 | — | not published |
| SKFF-M: Symmetric Key Foundry: SKFF-M-7 | — | not published |
| SKFF-M: Symmetric Key Foundry: SKFF-M-8 | — | not published |
| SKFF-M: Symmetric Key Foundry: SKFF-M-9 | — | not published |
| SKFF-M: Symmetric Key Foundry: SKFF-M-10 | — | not published |
| SKFF-M: Symmetric Key Foundry: SKFF-M-11 | — | not published |
| SKFF-M: Symmetric Key Foundry: SKFF-M-12 | — | not published |
| AKLC-M: Asymmetric Key Lifecycle: AKLC-M-1 | — | not published |
| AKLC-M: Asymmetric Key Lifecycle: AKLC-M-2 | — | not published |
| AKLC-M: Asymmetric Key Lifecycle: AKLC-M-3 | — | not published |
| AKLC-O: Asymmetric Key Lifecycle, the optional cases: AKLC-O-1 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-CHACHA20-1 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-CHACHA20-2 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-CHACHA20-3 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-CHACHA20-4 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-CHACHA20POLY1305-1 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-GCM-1 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-GCM-2 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-GCM-3 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-1 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-2 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-3 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-4 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-5 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-6 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-7 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-8 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-9 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-10 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-11 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-12 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-13 | — | not published |
| CS-BC-M: Basic Cryptographic: CS-BC-M-14 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-OAEP-1 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-OAEP-2 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-OAEP-3 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-OAEP-4 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-OAEP-5 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-OAEP-6 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-OAEP-7 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-OAEP-8 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-OAEP-9 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-OAEP-10 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-1 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-2 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-3 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-4 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-5 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-6 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-7 | — | not published |
| CS-AC-M: Advanced Cryptographic: CS-AC-M-8 | — | not published |
| CS-RNG-M: RNG Cryptographic: CS-RNG-M-1 | — | not published |
| CS-RNG-O: RNG Cryptographic, the optional cases: CS-RNG-O-1 | — | not published |
| CS-RNG-O: RNG Cryptographic, the optional cases: CS-RNG-O-2 | — | not published |
| CS-RNG-O: RNG Cryptographic, the optional cases: CS-RNG-O-3 | — | not published |
| CS-RNG-O: RNG Cryptographic, the optional cases: CS-RNG-O-4 | — | not published |
| OMOS-M: Opaque Managed Object Store: OMOS-M-1 | — | not published |
| OMOS-O: Opaque Managed Object Store, the optional cases: OMOS-O-1 | — | not published |
| SASED-M: Storage Array with Self-Encrypting Drives: SASED-M-1 | — | not published |
| SASED-M: Storage Array with Self-Encrypting Drives: SASED-M-2 | — | not published |
| SASED-M: Storage Array with Self-Encrypting Drives: SASED-M-3 | — | not published |
| TL-M: Tape Library: TL-M-1 | — | not published |
| TL-M: Tape Library: TL-M-2 | — | not published |
| TL-M: Tape Library: TL-M-3 | — | not published |
| AX-M: AES XTS: AX-M-1 | — | not published |
| AX-M: AES XTS: AX-M-2 | — | not published |
| QS-M: Quantum Safe: QS-M-1 | — | not published |
| QS-M: Quantum Safe: QS-M-2 | — | not published |
| PKCS11-M: PKCS#11: PKCS11-M-1 | — | not published |

### OASIS: the KMIP Test Cases

| Check | Rust | Last passed |
|---|:-:|---|
| TC-ADJUSTATTR: TC-ADJUSTATTR-1 | — | not published |
| TC-ADJUSTATTR: TC-ADJUSTATTR-2 | — | not published |
| TC-ADJUSTATTR: TC-ADJUSTATTR-3 | — | not published |
| TC-ADJUSTATTR: TC-ADJUSTATTR-4 | — | not published |
| TC-ADJUSTATTR: TC-ADJUSTATTR-5 | — | not published |
| TC-AESXTS: TC-AESXTS-1 | — | not published |
| TC-ASYNC: TC-ASYNC-1 | — | not published |
| TC-ASYNC: TC-ASYNC-2 | — | not published |
| TC-ASYNC: TC-ASYNC-3 | — | not published |
| TC-ASYNC: TC-ASYNC-4 | — | not published |
| TC-ASYNC: TC-ASYNC-5 | — | not published |
| TC-ASYNC: TC-ASYNC-6 | — | not published |
| TC-ASYNC: TC-ASYNC-7 | — | not published |
| TC-ASYNC: TC-ASYNC-8 | — | not published |
| TC-ASYNC: TC-ASYNC-9 | — | not published |
| TC-ASYNC: TC-ASYNC-10 | — | not published |
| TC-CERTATTR: TC-CERTATTR-1 | — | not published |
| TC-CREATE: TC-CREATE-SD-1 | — | not published |
| TC-CREG: TC-CREG-1 | — | not published |
| TC-CREG: TC-CREG-2 | — | not published |
| TC-CREG: TC-CREG-3 | — | not published |
| TC-CS: TC-CS-CORVAL-1 | — | not published |
| TC-DERIVEKEY: TC-DERIVEKEY-1 | — | not published |
| TC-DERIVEKEY: TC-DERIVEKEY-2 | — | not published |
| TC-DERIVEKEY: TC-DERIVEKEY-3 | — | not published |
| TC-DERIVEKEY: TC-DERIVEKEY-4 | — | not published |
| TC-DERIVEKEY: TC-DERIVEKEY-5 | — | not published |
| TC-DERIVEKEY: TC-DERIVEKEY-6 | — | not published |
| TC-DIGESTS: TC-DIGESTS-1 | — | not published |
| TC-DLOGIN: TC-DLOGIN-1 | — | not published |
| TC-DLOGIN: TC-DLOGIN-2 | — | not published |
| TC-DLOGIN: TC-DLOGIN-3 | — | not published |
| TC-DLOGIN: TC-DLOGIN-4 | — | not published |
| TC-DLOGIN: TC-DLOGIN-5 | — | not published |
| TC-DLOGIN: TC-DLOGIN-6 | — | not published |
| TC-DLOGIN: TC-DLOGIN-7 | — | not published |
| TC-DLOGIN: TC-DLOGIN-8 | — | not published |
| TC-DLOGIN: TC-DLOGIN-9 | — | not published |
| TC-DLOGIN: TC-DLOGIN-10 | — | not published |
| TC-DLOGIN: TC-DLOGIN-11 | — | not published |
| TC-DLOGIN: TC-DLOGIN-12 | — | not published |
| TC-DLOGIN: TC-DLOGIN-13 | — | not published |
| TC-ECC: TC-ECC-1 | — | not published |
| TC-ECC: TC-ECC-2 | — | not published |
| TC-ECC: TC-ECC-3 | — | not published |
| TC-ECDSA: TC-ECDSA-SIGN-DIGESTEDDATA-1 | — | not published |
| TC-ECDSA: TC-ECDSA-SIGN-1 | — | not published |
| TC-EXTRACTABLE: TC-EXTRACTABLE-1 | — | not published |
| TC-I18N: TC-I18N-1 | — | not published |
| TC-I18N: TC-I18N-2 | — | not published |
| TC-I18N: TC-I18N-3 | — | not published |
| TC-IMPEXP: TC-IMPEXP-1 | — | not published |
| TC-IMPEXP: TC-IMPEXP-2 | — | not published |
| TC-IMPEXP: TC-IMPEXP-3 | — | not published |
| TC-IMPEXP: TC-IMPEXP-4 | — | not published |
| TC-IMPEXP: TC-IMPEXP-5 | — | not published |
| TC-LOGIN: TC-LOGIN-1 | — | not published |
| TC-LOGIN: TC-LOGIN-2 | — | not published |
| TC-LOGIN: TC-LOGIN-3 | — | not published |
| TC-MD: TC-MD-1 | — | not published |
| TC-MD: TC-MD-2 | — | not published |
| TC-MD: TC-MD-3 | — | not published |
| TC-MD: TC-MD-4 | — | not published |
| TC-MD: TC-MD-5 | — | not published |
| TC-MD: TC-MD-6 | — | not published |
| TC-MD: TC-MD-21 | — | not published |
| TC-MD: TC-MD-22 | — | not published |
| TC-MD: TC-MD-23 | — | not published |
| TC-MD: TC-MD-24 | — | not published |
| TC-MDO: TC-MDO-1 | — | not published |
| TC-MDO: TC-MDO-2 | — | not published |
| TC-MDO: TC-MDO-3 | — | not published |
| TC-OFFSET: TC-OFFSET-1 | — | not published |
| TC-OFFSET: TC-OFFSET-2 | — | not published |
| TC-OTP: TC-OTP-1-SETUP | — | not published |
| TC-OTP: TC-OTP-1 | — | not published |
| TC-OTP: TC-OTP-1-CLEANUP | — | not published |
| TC-OTP: TC-OTP-2-SETUP | — | not published |
| TC-OTP: TC-OTP-2 | — | not published |
| TC-OTP: TC-OTP-3 | — | not published |
| TC-OTP: TC-OTP-4 | — | not published |
| TC-OTP: TC-OTP-5 | — | not published |
| TC-OTP: TC-OTP-2-CLEANUP | — | not published |
| TC-PGP: TC-PGP-1 | — | not published |
| TC-PING: TC-PING-1 | — | not published |
| TC-PKCS12: TC-PKCS12-1 | — | not published |
| TC-PKCS12: TC-PKCS12-2 | — | not published |
| TC-PKCS12: TC-PKCS12-3 | — | not published |
| TC-Q: TC-Q-CAP-1 | — | not published |
| TC-Q: TC-Q-CAP-2 | — | not published |
| TC-Q: TC-Q-CRED-1 | — | not published |
| TC-Q: TC-Q-CREG-1 | — | not published |
| TC-Q: TC-Q-PROF-1 | — | not published |
| TC-Q: TC-Q-PROF-2 | — | not published |
| TC-Q: TC-Q-PROF-3 | — | not published |
| TC-Q: TC-Q-RNGS-1 | — | not published |
| TC-Q: TC-Q-RNGS-2 | — | not published |
| TC-Q: TC-Q-RNGS-3 | — | not published |
| TC-Q: TC-Q-RNGS-4 | — | not published |
| TC-Q: TC-Q-RNGS-5 | — | not published |
| TC-Q: TC-Q-RNGS-6 | — | not published |
| TC-Q: TC-Q-S2C-PROF-1 | — | not published |
| TC-Q: TC-Q-S2C-PROF-2 | — | not published |
| TC-Q: TC-Q-S2C-1 | — | not published |
| TC-Q: TC-Q-S2C-2 | — | not published |
| TC-Q: TC-Q-VAL-1 | — | not published |
| TC-Q: TC-Q-VAL-2 | — | not published |
| TC-REENCRYPT: TC-REENCRYPT-1 | — | not published |
| TC-REENCRYPT: TC-REENCRYPT-2 | — | not published |
| TC-REENCRYPT: TC-REENCRYPT-3 | — | not published |
| TC-REENCRYPT: TC-REENCRYPT-4 | — | not published |
| TC-REENCRYPT: TC-REENCRYPT-5 | — | not published |
| TC-REENCRYPT: TC-REENCRYPT-6 | — | not published |
| TC-REKEY: TC-REKEY-1 | — | not published |
| TC-REKEY: TC-REKEY-2 | — | not published |
| TC-REKEY: TC-REKEY-3 | — | not published |
| TC-REKEY: TC-REKEY-4 | — | not published |
| TC-REKEY: TC-REKEY-5 | — | not published |
| TC-REKEY: TC-REKEY-6 | — | not published |
| TC-REKEY: TC-REKEY-7 | — | not published |
| TC-REKEY: TC-REKEY-8 | — | not published |
| TC-REKEY: TC-REKEY-9 | — | not published |
| TC-REKEY: TC-REKEY-10 | — | not published |
| TC-REKEY: TC-REKEY-11 | — | not published |
| TC-REKEY: TC-REKEY-12 | — | not published |
| TC-RNG: TC-RNG-ATTR-1 | — | not published |
| TC-RNG: TC-RNG-ATTR-2 | — | not published |
| TC-RSA: TC-RSA-SIGN-DIGESTEDDATA-1 | — | not published |
| TC-SENSITIVE: TC-SENSITIVE-1 | — | not published |
| TC-SETATTR: TC-SETATTR-1 | — | not published |
| TC-SETATTR: TC-SETATTR-2 | — | not published |
| TC-SETATTR: TC-SETATTR-3 | — | not published |
| TC-SETATTR: TC-SETATTR-4 | — | not published |
| TC-SJ: TC-SJ-1 | — | not published |
| TC-SJ: TC-SJ-2 | — | not published |
| TC-SJ: TC-SJ-3 | — | not published |
| TC-SJ: TC-SJ-4 | — | not published |
| TC-SJ: TC-SJ-5 | — | not published |
| TC-SJ: TC-SJ-6 | — | not published |
| TC-STREAM: TC-STREAM-ENC-1 | — | not published |
| TC-STREAM: TC-STREAM-ENC-2 | — | not published |
| TC-STREAM: TC-STREAM-ENCDEC-1 | — | not published |
| TC-STREAM: TC-STREAM-HASH-1 | — | not published |
| TC-STREAM: TC-STREAM-HASH-2 | — | not published |
| TC-STREAM: TC-STREAM-HASH-3 | — | not published |
| TC-STREAM: TC-STREAM-MAC-1 | — | not published |
| TC-STREAM: TC-STREAM-SIGN-1 | — | not published |
| TC-STREAM: TC-STREAM-SIGNVFY-1 | — | not published |
| TC-WRAP: TC-WRAP-1 | — | not published |
| TC-WRAP: TC-WRAP-2 | — | not published |
| TC-WRAP: TC-WRAP-3 | — | not published |

## Suite `security`

### Security: who is let in

| Check | Rust | Last passed |
|---|:-:|---|
| TLS 1.0 is refused: nothing newer offered | — | not published |
| TLS 1.1 is refused: nothing newer offered | — | not published |
| A client without a certificate is refused: nor a credential | — | not published |
| A certificate of another authority is refused: one made here | — | not published |
| A certificate that has ended is refused: that of --ended-cert | — | not published |

### Security: a second client and a key of the first

| Check | Rust | Last passed |
|---|:-:|---|
| Locate: a key of the first client | — | not published |
| Get: a key of the first client | — | not published |
| Get Attributes: a key of the first client | — | not published |
| Encrypt: a key of the first client | — | not published |
| Add Attribute: a key of the first client | — | not published |
| Revoke: a key of the first client | — | not published |
| Destroy: a key of the first client | — | not published |

### Security: messages that are wrong

| Check | Rust | Last passed |
|---|:-:|---|
| Cut: its first four bytes: sent once, with a connection of another client open | — | not published |
| Cut: half of it: sent once, with a connection of another client open | — | not published |
| Too long: it says that it has 2 GB: sent once, with a connection of another client open | — | not published |
| Too long: a text of 8 MB: sent once, with a connection of another client open | — | not published |
| Too deep: 10,000 structures: sent once, with a connection of another client open | — | not published |
| Wrong length: an item longer than its structure: sent once, with a connection of another client open | — | not published |
| Wrong length: an Integer of 8 bytes: sent once, with a connection of another client open | — | not published |
| Wrong length: a negative one: sent once, with a connection of another client open | — | not published |

## Suite `load`

### Load: each operation, over one connection

| Check | Rust | Last passed |
|---|:-:|---|
| Query: Server Information | ✅ | C5.31 2026-12-28; P0.17 2026-12-28 |
| Get: an AES-256 key | ✅ | C5.31 2026-12-28; P0.17 2026-12-28 |
| Get Attributes: its State | ✅ | C5.31 2026-12-28; P0.17 2026-12-28 |
| Locate: by its name | ✅ | C5.31 2026-12-28; P0.17 2026-12-28 |
| Encrypt: 1 KB, AES-GCM | ✅ | C5.31 2026-12-28; P0.17 2026-12-28 |
| Create and Destroy: an AES-256 key, both | ✅ | C5.31 2026-12-28; P0.17 2026-12-28 |

### Load: more connections at once

| Check | Rust | Last passed |
|---|:-:|---|
| Get: 1 connection | ✅ | C5.31 2026-12-28; P0.17 2026-12-28 |
| Get: 4 connections at once | ✅ | C5.31 2026-12-28; P0.17 2026-12-28 |
| Get: 16 connections at once | ✅ | C5.31 2026-12-28; P0.17 2026-12-28 |

## Suite `tools`

### The command line, kmipkit

| Check | Rust | Last passed |
|---|:-:|---|
| info: the server and its operations | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| key create, list, revoke and destroy: an AES-256 key | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| encrypt and decrypt: a file, with envelope encryption | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| run, with a secret of the server: a Secret Data, in a variable of the program | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| send, an operation written in a file: Get Attributes, in JSON and in XML | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| attribute add, get and delete: an attribute of a vendor | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| key list of identifiers, and retire: an Active AES-256 key | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| key import and export, in PEM: an RSA private key | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| certificate import and show: an X.509 certificate, in DER | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |
| object backup and restore: an Active AES-256 key, in the place of itself | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| crypto encrypt and decrypt: a file, encrypted by the server with AES-GCM | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| crypto sign and verify: a file, with RSA-2048, PKCS#1 v1.5 and SHA-256 | ✅ | K0.10 2026-12-30; P0.17 2026-12-28 |
| info, of all that Query says: each function in a request | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| server ping: one request | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| policy fetch, of a policy that the server keeps: a policy, in an Opaque Object | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |

### The probe, kmipkit-probe

| Check | Rust | Last passed |
|---|:-:|---|
| Read only: one version and one transport, and then a key with the profile it wrote | ✅ | C5.31 2026-12-30; K0.10 2026-12-30; P0.17 2026-12-28 |
| A whole run: one version and one transport, and then a key with the profile it wrote | ✅ | C5.31 2026-12-30; K0.10 2026-12-30 |

### The PKCS#11 module

| Check | Rust | Last passed |
|---|:-:|---|
| Signing: ECDSA with P-256 and SHA-256 | ✅ | C5.31 2026-12-28; K0.10 2026-12-30 |
| Encrypting: AES-256-GCM | ✅ | C5.31 2026-12-28; K0.10 2026-12-30; P0.17 2026-12-28 |

### The Terraform provider

| Check | Rust | Last passed |
|---|:-:|---|
| apply, plan and destroy: an AES-256 key | ❌ |  |

### The operator of Kubernetes

| Check | Rust | Last passed |
|---|:-:|---|
| A KmipObject, made and destroyed: an AES-256 key | ❌ |  |

<!-- End of the table of the verifications. -->
