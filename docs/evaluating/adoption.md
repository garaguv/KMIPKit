# Adopting it: scope, fit, and how to leave

For those who decide whether KMIPKit goes into a product: what it covers,
when it is the wrong choice, what it costs to learn, how to keep it behind
an interface of your own, and what leaving it involves.

## What it is, and what it is not

The scope was decided at the start
([decision 0002](../decisions/0002-scope.md)); envelope encryption came later
([decision 0043](../decisions/0043-envelope-encryption.md)):

| In scope | |
|---|---|
| A KMIP **client** | Every client-to-server operation of the specification, and answering every server-to-client one. |
| KMIP **2.0, 2.1 and 3.0** | One code base; the version is agreed with the server. 3.0 follows the OASIS draft. |
| **TTLV, JSON and XML**, over **TLS** and **HTTPS** | Every combination. |
| A **high-level interface** | An application does not need to know a tag, TTLV or a batch item. The lower layers are public too, for who needs them. |
| **[Envelope encryption](../envelope.md)** | Data encrypted in the program, with a data key that the KMS protects. |
| **Rust, C, Java, C#, C++, Python, Go, Node.js** | One implementation, in Rust; the others call it. |

| Out of scope | |
|---|---|
| A KMIP **server**, a proxy, a gateway | The repository has a small server for its own tests. It is not a product. |
| **KMIP 1.x** | Not written, not read. A server that only speaks 1.x cannot be used. |
| **A cryptographic library** | *Encrypt*, *Sign* and the rest are requests to the server. It has no cipher of its own: what it does compute in the program (envelope encryption, blind indexes, hashes, the verification of a signature) is OpenSSL's ([the whole list](licensing.md#cryptography-for-an-export-or-compliance-review)). |
| **A key store, a cache, a policy engine** | It keeps no state between calls except connections, and the data keys of an envelope if [the program asks](../decisions/0054-limits-of-a-reused-data-key.md). What to do with a key once fetched is the application's. Policies are in a package apart, [crypto-agility](../agility.md). |
| **The non-KMIP interfaces of a product** | A vendor's own REST API is not KMIP. What a vendor adds *inside* KMIP is covered ([vendors.md](../vendors.md)). |

The project states which client profiles of KMIP the library meets, with
which TLS settings and which test shows each clause:
[the KMIP client profiles](../client-profiles.md). The library reads
and writes every message of the 609 OASIS test cases, with the exceptions
listed one by one in [testing.md](../testing.md#known-deviations); all
that is evidence, not a certificate: OASIS certifies no product.

## When not to use it

- **You need something mature and supported today.** 1.0.0 was
  the first stable release, 1.6.1 is the latest. Its history is short, all of December 2026 (C# and
  C++ start at 1.0.0), and it has one maintainer
  ([governance](governance.md), [releases](../releases.md)). If your policy needs a supplier, a
  contract or a stable branch, this is not it yet.
- **Your server speaks only KMIP 1.x.**
- **You cannot have OpenSSL.** TLS is OpenSSL's, by decision
  ([0008](../decisions/0008-tls-with-openssl.md)): the cipher suites the
  KMIP profiles require are not in rustls. A build with another TLS
  library does not exist.
- **You need a FIPS-validated client stack with papers.** KMIPKit has none: the
  papers are those of the OpenSSL you run it with, and not every use of it is
  an approved service. [FIPS 140](../fips.md) says what each package can use.
- **Your key manager is not a KMIP server.** The key services of the large
  cloud providers have their own protocols and SDKs. KMIP is for servers
  that implement it: many HSMs and on-premises key managers.
- **Your server's vendor gives you a client it supports**, and you use
  nothing else. The vendor's client will follow that server's quirks
  first; KMIPKit follows the standard first.
- **Your platform is not among the tested ones** and you cannot test it
  yourself ([platforms](../platforms.md#what-is-not-tested)).
- **Your Java is older than 22**, your .NET older than 8, your C++ compiler
  without C++20, your Python older than 3.11, your Go older than 1.26 or your Node.js
  older than 22.13.
- **You only need to read one key once.** A dependency with a native
  library is a lot for that; your server's command-line tool may do.

And when it fits: you talk to a KMIP 2.x or 3.0 server, perhaps to more
than one product, from one or several of these eight languages; you want
the standard's behaviour by default and a written record of where a server
departs from it; and you can take a prebuilt library (Linux, macOS and
Windows on the processors the release builds for) or build from source.

## Does it duplicate something you have?

It replaces a KMIP client, not a TLS stack or a cryptographic library:

- If your product already links OpenSSL, KMIPKit built from source uses
  that same OpenSSL; it does not bring a second TLS implementation. Many
  files of a release carry a copy of their own
  ([which](../releases.md#openssl-in-the-prebuilt-libraries)).
- If your product is rustls-only, KMIPKit adds OpenSSL to it. That is the
  cost of the decision above.
- It brings no HTTP client, no async runtime unless you ask for one
  (`tokio`, optional), no logging library (its logs go to the `log` facade,
  which the program's own logger reads) and no serialization framework
  ([the dependency tree](supply-chain.md#the-dependency-tree)).
- In Java, C#, C++, Python, Go and Node.js it adds one native library and no other package.

## One core under every language

```mermaid
flowchart TD
    R["Rust program"] --> K
    C["C program"] --> F
    J["Java (FFM)"] --> F
    CS["C# (LibraryImport)"] --> F
    CPP["C++ (C ABI)"] --> F
    P["Python (ctypes)"] --> F
    G["Go (cgo)"] --> F
    N["Node.js (Node-API)"] --> F
    F["kmipkit_c: the C ABI<br/>no behaviour of its own"] --> K
    K["kmipkit: the Rust library"] --> O["OpenSSL: the system's,<br/>or built into kmipkit_c"]
    O --> S[("KMIP server")]
```

A request written in Go and one written in Rust are encoded, sent and
checked by the same code. So a behaviour is fixed once, a difference with a
server is found once, and the eight verification programs must give the
same report for the same server
([architecture](../architecture.md), [decision 0020](../decisions/0020-the-bindings.md)).
The cost: every language needs the native library, and through it OpenSSL,
on the machine where it runs.

## What it costs to learn

- **One shape.** Every operation is a call that takes what the operation
  needs and is sent: in Rust, `client.create_aes_key(256, KeyPurpose::Encrypt)?.name("k").send()`.
  The other languages have a request and a response per operation, with the
  same names.
- **One page to start** in each language, from a program that runs, and a
  program per task to copy from (connecting, the life of a key, encrypting,
  signing, wrapping, certificates, pools, diagnostics):
  [Rust](../rust.md), [C](../c-abi.md), [Java](../java.md),
  [C#](../csharp.md), [C++](../cpp.md), [Python](../python.md), [Go](../go.md), [Node.js](../node.md).
- **KMIP itself** is the larger part of what there is to learn: what an
  object's state allows, which attributes a server sets. [What KMIP
  is](../kmip.md) and the [glossary](../glossary.md) are the start; the
  rest is your server's documentation, and what it really does can be
  measured ([`verifications/`](../../verifications/README.md)).
- **When something fails**, the error has a kind, and usually a hint that
  says what to check ([diagnostics.md](../diagnostics.md)).

## Keeping it behind an interface of your own

An application usually needs a handful of things from a key manager.
Declare those in your own words and let one type be the only place that
names KMIPKit:

```rust
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::{Client, Error};

/// What this application needs from a key manager.
trait KeyService {
    /// Makes a 256-bit key with this name; returns its identifier.
    fn new_key(&mut self, name: &str) -> Result<String, ServiceError>;
    /// The bytes of a key.
    fn key_bytes(&mut self, id: &str) -> Result<Vec<u8>, ServiceError>;
    /// Removes a key.
    fn destroy_key(&mut self, id: &str) -> Result<(), ServiceError>;
}

/// The application's own error: what it decides by, not the library's type.
enum ServiceError {
    /// Nothing reached the server: asking again is safe.
    NotSent(String),
    /// Anything else.
    Failed(String),
}

impl From<Error> for ServiceError {
    fn from(error: Error) -> ServiceError {
        if error.nothing_was_sent() {
            ServiceError::NotSent(error.to_string())
        } else {
            ServiceError::Failed(error.to_string())
        }
    }
}

/// The only type that knows KMIPKit.
struct KmipKeys(Client);

impl KeyService for KmipKeys {
    fn new_key(&mut self, name: &str) -> Result<String, ServiceError> {
        let created = self.0.create_aes_key(256, KeyPurpose::Encrypt)?.name(name).send()?;
        Ok(created.unique_identifier.to_string())
    }

    fn key_bytes(&mut self, id: &str) -> Result<Vec<u8>, ServiceError> {
        let got = self.0.get(id).send()?;
        match got.object.key_bytes() {
            Some(bytes) => Ok(bytes.to_vec()),
            None => Err(ServiceError::Failed("not a key in bytes".into())),
        }
    }

    fn destroy_key(&mut self, id: &str) -> Result<(), ServiceError> {
        self.0.destroy(id).send()?;
        Ok(())
    }
}
```

What makes this easy with KMIPKit:

- **Identifiers are text**, the server's own. Nothing of the library is
  stored with your data, unless you seal it with
  [envelope encryption](../envelope.md).
- **Keys and data come out as bytes.** (`to_vec()` above makes a copy that
  is yours to erase; see [secrets.md](../secrets.md).)
- **Errors reduce to a number**: fifteen kinds, the same in every language
  ([diagnostics.md](../diagnostics.md#error-kinds)).
- **A client is a plain value**, or a pool that lends one. No
  initialisation call, no background thread unless you use the
  asynchronous pool from C or a binding, and nothing global but where the
  logs go and the profiles loaded from files.

The same wrapper in the other languages is a class or a struct around
their `Client`; their guides show the calls.

A wrapper also gives you the place to test without a server: implement
your interface in memory. If you want the real client against a fake
server instead, `Client::over(transport, version)` takes any transport,
which is how the library's own tests run.

## Switching to another library

What you would have to change, and what you would not:

| | |
|---|---|
| **Your keys** | Nothing. They are in the server, as standard KMIP objects with standard attributes. Any other KMIP client, or the server's own tools, reads them. KMIPKit adds no attribute or naming scheme of its own, with two exceptions, if you use them. [Moving keys to another server](../transfer.md) leaves on each object it makes there an *Alternative Name* that starts with `kmipkit-transfer:`, which can be deleted. And the package of crypto-agility writes on each object made under its policies [which ones they were](../agility.md#which-policies-each-object-was-made-under), and finds the keys it rotates [by their names](../agility.md#keys-by-name-rotation-and-the-inventory): standard attributes both. |
| **Your stored identifiers** | Nothing. They are the server's *Unique Identifiers*, as text. |
| **Your code** | The type behind your interface, if you made one; otherwise every place that calls the library. The calls map one to one to KMIP operations, so they translate to any client that has them. |
| **Options you turned on for a server** (`EnumerationNames`, `UnreadableAttributes`, vendor tables) | They compensate for what your server does differently from the standard. Another client will meet the same server: the report of what it does differently ([`docs/interop/`](../interop/README.md), or your own run of the verification) is what you take with you. |
| **Your build** | Remove the native library and, if nothing else uses it, OpenSSL. |
| **Data formats, files, services** | None to migrate, unless you used [envelope encryption](../envelope.md) or [blind indexes](../blind-index.md): that data is in a format of KMIPKit's, [documented](../envelope/format.md) and with test vectors, so open it with the library before you leave, or write a reader. The library runs no service. A server profile you made is a YAML file in [an open format](../profiles/format.md). |

And the other way of leaving, if the project stops: the licence lets you
keep the code and change it, and the repository has everything needed to
do so ([governance](governance.md#who-maintains-it)).
