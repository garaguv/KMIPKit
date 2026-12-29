# Architecture

Where everything lives and how a request flows. For why it is this way,
each section links to its [decision record](decisions/README.md).

## Overview

There is one implementation of KMIP in this repository: the Rust library,
`kmipkit`. Every other language reaches it through one door, the C ABI.

```mermaid
flowchart TD
    subgraph Applications
        R["Rust"]
        C["C"]
        J["Java<br/>bindings/java (FFM)"]
        CS["C#<br/>bindings/csharp (LibraryImport)"]
        CPP["C++<br/>bindings/cpp (C ABI)"]
        P["Python<br/>bindings/python (ctypes)"]
        G["Go<br/>bindings/go (cgo)"]
        N["Node.js<br/>bindings/node (Node-API)"]
    end
    F["crates/kmipkit-ffi: the library kmipkit_c<br/>extern &quot;C&quot; functions, generated headers<br/>no behaviour of its own"]
    K["crates/kmipkit: the Rust library<br/>client, protocol, encodings, transport"]
    O["OpenSSL: TLS<br/>the system's, or built into kmipkit_c"]
    S[("KMIP server")]
    X["spec/, vendors/: tables from the specification<br/>crates/xtask generates code for every language"]
    R --> K
    C --> F
    J --> F
    CS --> F
    CPP --> F
    P --> F
    G --> F
    N --> F
    F --> K
    K --> O --> S
    X -. generates .-> K
    X -. generates .-> F
    X -. generates .-> J
    X -. generates .-> CS
    X -. generates .-> CPP
    X -. generates .-> P
    X -. generates .-> G
    X -. generates .-> N
```

Three consequences, which the rest of the repository relies on:

- **A behaviour exists once.** How a message is encoded, when a request
  is sent again, what an error means: decided in `kmipkit`, the same in
  eight languages ([decision 0019](decisions/0019-the-c-abi.md),
  [0020](decisions/0020-the-bindings.md)).
- **A protocol number is written once**, in the tables of `spec/`, copied
  from the OASIS documents. Every constant in every language is generated
  from them ([codegen.md](codegen.md)).
- **A server is verified the same way from every language**: the
  programs of `verifications/` must give the same report
  ([decision 0016](decisions/0016-verification-is-its-own-project.md)).

## The Rust library

`kmipkit` is a single crate split into layers. Each layer only depends on
the layers below it.

```
            ┌────────────────────────────────────────────────┐
  public →  │ client        fluent, high-level API            │
            │ s2c           handling server-to-client requests │
            ├────────────────────────────────────────────────┤
            │ transport     TLS (port 5696) and HTTPS, OpenSSL │  ← the only layer doing I/O
            ├────────────────────────────────────────────────┤
            │ protocol      messages, objects, attributes,     │
            │               one Request/Response per operation │
            ├────────────────────────────────────────────────┤
            │ codec         TTLV ⇄ JSON, TTLV ⇄ XML            │
            │ ttlv          TTLV values, binary encode/decode  │
            ├────────────────────────────────────────────────┤
            │ spec          GENERATED tags, enums, masks       │
            │ vendors       GENERATED, one module per vendor   │
            │ version       Version, VersionSet                │
            └────────────────────────────────────────────────┘
```

Every layer is complete: every client-to-server and server-to-client
operation of KMIP 2.0, 2.1 and 3.0, over TLS and HTTPS, in TTLV, JSON and
XML. Of these layers only `transport` touches the network or the file system,
but for the files a program loads (`profiles::load_file`, `vendors::load_file`, with the
`profile-files` feature); everything below it is pure, which is what lets the asynchronous client share it
([decision 0007](decisions/0007-synchronous-first-io-free-core.md),
[0015](decisions/0015-async-is-a-second-client.md)).

Over `client` are the modules that do a whole task with it: `envelope` and
`blind_index` ([envelope.md](envelope.md), [blind-index.md](blind-index.md)),
`signing` and `jws` ([platform-keys.md](platform-keys.md), [jwt.md](jwt.md)),
`byok` ([byok.md](byok.md)) and `transfer` ([transfer.md](transfer.md)). `tape`
([tape.md](tape.md)) makes attributes, and sends nothing.
`envelope` and `transfer` also read and write the files the program names.
`telemetry` turns what a trace is told into metrics and spans
([telemetry.md](telemetry.md)).

## Layers

### `version`
The three supported versions (`Version::V2_0`, `V2_1`, `V3_0`) and `VersionSet`,
used everywhere to say "this exists in these versions".

### `spec` (generated)
One Rust enum per KMIP concept: `Tag` (414 tags), 66 enumerations such as
`ObjectType`, `Operation` or `ResultReason` (and `Pkcs11Function` and
`Pkcs11ReturnCode`, whose names are PKCS#11's), and 4 bit-mask types such as
`CryptographicUsageMask`. Every tag, value and bit knows the versions in which
it is defined. This is the **only** place where protocol numbers appear.
Shared behaviour lives in the hand-written traits `Enumeration` and `Mask`
(`spec/mod.rs`). See [codegen.md](codegen.md).

### `vendors` (generated)
What each vendor's product adds to KMIP: its tags and the values it adds to
enumerations, one module per vendor (`vendors::cosmian`), generated from
`vendors/<vendor>/`. Apart from `spec` because two vendors may use one number
for two things: the code names the vendor by the type it uses. The traits and
data types the modules share are hand-written (`vendors/mod.rs`). See
[vendors.md](vendors.md).

### `ttlv`
A tree of items (`Ttlv` = tag + `Value`) and the binary `encode` / `decode`
functions (KMIP §10.1 in all three versions).

- **Tags** are `TagId`s: any 3-byte value outside the specification's *unused*
  ranges, so vendor extensions and tags from newer versions decode instead of
  failing the whole message. `TagId::known()` gives the `spec::Tag`, if any.
- **Strict where the specification is precise:** fixed lengths per item type,
  multiples of eight for structures and Big Integers, booleans only 0 or 1,
  valid UTF-8, children that end exactly where their structure ends, no trailing
  bytes.
- **Lenient where it is silent:** the content of padding bytes is not checked
  (the encoder always writes zeros).
- **Bounded:** `Limits` caps message size (16 MiB) and nesting depth (64) by
  default (`decode`, for bytes in memory already, caps only the depth), and the depth is never more than `Limits::DEEPEST` (128), so that
  no message can overflow the stack; `message_length` reads a header to frame messages on a stream.
- **Erased:** dropping a `Value` overwrites its bytes and text with zeros,
  and `encode` allocates its buffer once. See [secrets.md](secrets.md).
- **Version-agnostic:** it accepts every item type, including the KMIP 3.0
  ones. Whether an item type or tag is valid for the negotiated version is
  checked by `protocol`.

### `codec`
Converts between the TTLV tree and the XML and JSON encodings defined in the
KMIP Profiles (§5.4.1 and §5.5.1, the same in all three versions):
`codec::xml` and `codec::json`, each with `encode`, `decode` and `decode_with`.

- **Names** come from the generated tables (`wire_name`, `tag_values`), so
  there is exactly one place that maps a tag or value to its XML/JSON name.
  Tags and values without a name are written in hexadecimal, so every tree
  converts without loss.
- **Same tree as TTLV:** decoding XML, JSON or TTLV of one message gives equal
  `Ttlv` values. Big Integers are sign-extended to a multiple of eight bytes on
  decoding, as in TTLV.
- **Lenient where the Profiles are, strict elsewhere:** every form the Profiles
  allow is accepted (hex or names, `TTLV` elements, optional `type` for
  structures, the KMIP namespace); anything else (unknown attributes or
  members, stray text, DTDs, fractional numbers) is an error with the path of
  the offending item.
- **Limits:** the `ttlv::Limits` size and depth limits apply to the document.
- Parsing uses two small, widely used crates: `roxmltree` (read-only XML, no
  DTD or external entities) and `serde_json`, which hands over each value as
  it is read, so that no tree of the JSON is made. Output is written by hand.

### `protocol`
The typed model of KMIP:

- `message`: request and response messages, headers and batch items. **All**
  message-level differences between 2.x and 3.0 live here.
- `credential`: the credentials of a request header. `Debug` output never
  shows passwords, hashes or tickets.
- `attributes`: `Attribute`, one variant per attribute of the specification,
  declared as a table (one line per attribute: Rust value and encoding);
  structured values (`Name`, `Link`, `CryptographicParameters`, ...) have their
  own types. Attributes this library does not know are kept whole
  (`Attribute::Other`).
- `Identifier`: how one object refers to another (*Unique Identifier* fields
  and links), with its per-version encodings.
- `objects`: `ManagedObject` (keys, certificates, secret data, ... and the
  KMIP 3.0 credential objects), the `KeyBlock` they carry and `KeyMaterial`,
  with one variant per *Transparent* key layout. `Debug` output never shows
  key material.
- `operations/`: one file per operation, each with an `XxxRequest` and an
  `XxxResponse` type. Both implement `Payload` (`encode` to and `decode` from
  the fields of a payload); the request also implements `Operation`, which
  names the operation and its response type (see
  [decision 0006](decisions/0006-request-response-per-operation.md)).
  The payloads are declared as tables with the `payload!` and `structure!`
  macros of `layout` (see [adding-an-operation.md](adding-an-operation.md));
  the few a table cannot express are written by hand and say why.
- `description`: those same tables for a program that runs: the fields of every
  request and response, the structures and the attributes, in each version
  ([how to use it](rust/requests.md#what-a-message-is-made-of)). Each kind and
  each encoding of `layout` says there, beside its code, which forms it takes.
  `Item` and `Payload` are public traits that a program may implement, so what a
  type is made of is in two traits of the crate, `Table` and `Described`.
  There are 66: the 64 client-to-server operations, and *Notify* and
  *Put*, which only servers send.
- `layout`: the vocabulary of those tables. A field is `kind[tag]`: how often
  it appears (`Required`, `Optional`, `Repeated`, or `Target` for the *Unique
  Identifier* that 2.x lets a request omit) and how its value is encoded
  (`Integer`, `TextString`, `Enumerate<T>`, `Typed<T>`, ...). The macros only
  call `fields::Reader` and `fields::Writer`, so declared and hand-written
  structures behave the same.

Everything in `protocol` is pure: it turns typed values into TTLV and back for a
given `Version`, without I/O.

Every structure is read with `fields::Reader` and written with
`fields::Writer` (`protocol/fields.rs`), which give the whole layer the same
behaviour:

- **Decoding accepts any field order; encoding is canonical** (the order of the
  specification's tables).
- **Nothing is dropped:** a field that was not read is an error
  (`Error::Unexpected`), so a structure is either understood completely or
  rejected.
- **Version checks come from the generated tables:** reading or writing a tag
  or an enumeration value that does not exist in the message's version is
  `Error::NotInVersion`.
- **Unknown enumeration values are kept** as `Enumerated::Unknown(number)`.

A message is read in the version its own header declares; a version this
library does not support is `Error::UnsupportedVersion`. Batch item payloads
are kept as their list of fields: the operation types decode them.

### `transport`
Moves bytes: the `Transport` trait has one method, `exchange(request bytes) ->
response bytes`, both in TTLV (and `Responder` is its reverse, for
[`s2c`](#s2c)). Straight over TLS on port 5696
(`transport::tls`) and HTTPS (`transport::https`: HTTP/1.1 `POST` to `/kmip`),
both on OpenSSL. `transport::aio` has the same two for the
asynchronous client (feature `tokio`): only reading and writing are written
again; what a message is, where it ends and what an HTTP response means is
the code of the synchronous ones. The layers below never do I/O, so nothing
in them changed.

Either transport can write messages in JSON or XML instead of TTLV
(`Encoding`): it translates with `codec` on the way out and back, so the
layers above only ever see TTLV. HTTPS is implemented here rather than with an
HTTP library; see
[decision 0010](decisions/0010-https-and-text-encodings-in-the-transport.md).

`TlsConfig` holds the settings: certificate authorities, client certificate
(PEM or PKCS#12), server name, cipher suites, timeout. TLS 1.2 is the minimum
and the server's certificate and name are verified unless
`insecure_skip_verification()` is called. Errors say which stage failed:
`Configuration`, `Io`, `Handshake`, `Framing`, `Encoding`, `DecodeText`
(JSON or XML that is not KMIP) or `Http`; a closed listener is
`ListenerClosed`.

### `client`
What applications use: `Client::builder(host).tls(config).connect()`
(with `.https()` and `.encoding(Encoding::Json)` for the other transports),
version negotiation, and fluent calls such as
`client.create_aes_key(256).name("x").send()`.

- Each operation is a method of `Client` returning a `Call<Request>`; methods
  of the call only fill the `protocol` request type, and contain no encoding
  logic. `send()` returns the operation's response type. The methods of
  `Client` take what the operation always needs, those of the call what is
  asked most often, and `Call::with` reaches every other field. They are in
  `client/calls/`, one file per group: `objects`, `attributes`,
  `cryptography`, `server`; and `retire`, `client.retire(id, reason)`,
  which is not one operation but up to three requests in a row
  ([shortcuts.md](shortcuts.md#retiring-an-object)).
- Attributes are given in two equivalent ways, which mix:
  `.attribute(Attribute::Extractable(false))`, or `.extractable(false)`, a
  method of the `WithAttributes` trait. The trait has one method per
  attribute and is generated from the same table as `Attribute`
  (`protocol/attributes/mod.rs`: `Variant(value) = Encoding => method`), so
  an attribute added there gets its method in every call that takes
  attributes, and in `Vec<Attribute>`. It is a trait, not inherent methods,
  so that 122 methods are documented once instead of once per call.
- `Client::send(&request)` sends one request in a message of its own. Server
  failures are returned as `Err(Error::Server { status, reason, message, sent })`
  (`sent`: how the request was written, which `Error::hint` reads);
  a request the server performs asynchronously as
  `Err(Error::Pending(correlation value))`, to `poll` later.
  `Call::asynchronous(indicator)` sets the *Asynchronous Indicator* that lets
  or makes the server do so.
- `Client::batch()` (`client/batch.rs`) sends several requests in one message:
  `batch.add(&request)` returns a `Receipt<Request>`, and
  `results.get(&receipt)` the response type of that request or its own error
  (`Error::NotPerformed` if the server stopped before it). The client assigns
  the *Unique Batch Item IDs* where the version has them and matches answers
  by them, or by position. `Identifier::placeholder()` names the object of
  the request before.
- `client/identifiers.rs` checks that a response to an operation on one
  object carries the *Unique Identifier* its request named, on the TTLV
  tree as it travels, the same for every operation and version: a single
  request, each request of a batch, a raw send. A mismatch is
  `Error::IdentifierMismatch`; `IdentifierCheck::Off` turns it off
  ([decision 0029](decisions/0029-a-response-names-the-object-of-its-request.md)).
- Every response type has three fields of type `Raw`: `raw_ttlv`, `raw_json`
  and `raw_xml`. The one of the connection's encoding holds the whole
  response message exactly as the server sent it (`bytes()`, and `text()`
  for JSON and XML); the other two are empty. Nothing is converted to fill
  them: a transport gives the text it received through
  `Transport::exchange_keeping_text`, and one that does not gives only
  TTLV. The `payload!` macro adds the fields to every `in ResponsePayload`
  structure; the client fills them. The responses of a batch share one
  message. It is erased from memory with the last response that holds it,
  and is not part of what a response says: it does not count in `==` and is
  not encoded.
- Both paths share `Client::round_trip` (message out, message back: the one
  place where messages are encoded, travel and are decoded) and `result`
  (one batch item to a typed response or an error).
- The version is negotiated with *Discover Versions* (asked in 3.0, then 2.1,
  then 2.0, without credentials) unless the application fixes it.
- What a client is apart from its connection (the version it speaks, what
  it sends with every request, what an answer means, whether a request may
  be sent again) is `client/core.rs`, which does no I/O. The synchronous
  `Client` and the asynchronous one (`kmipkit::aio`, feature `tokio`) each
  have a `Core` and differ only in how they carry the bytes
  ([decision 0015](decisions/0015-async-is-a-second-client.md)).
- A lost connection is opened again (one the server closed while idle,
  before anything is written: `Transport::can_be_reused`), and a request is repeated only when
  doing it twice cannot differ from doing it once, or the program says so (`Retry::also`); `client/pool.rs` shares
  connections between threads
  ([connections.md](connections.md),
  [decision 0014](decisions/0014-connections-reconnect-retry-pool.md)).
- Everything the client decides (timeouts, retries, sizes, versions) is a
  setting of the builder with a default ([configuration.md](configuration.md),
  [decision 0017](decisions/0017-client-decisions-are-settings.md)).
- Every error has one of fifteen kinds with a fixed number (`client/kind.rs`),
  an origin (the server or the library) that the kind decides and, when the
  library can tell, a hint; `client/trace.rs` tells a program
  about every exchange without its secrets ([diagnostics.md](diagnostics.md),
  [decision 0018](decisions/0018-errors-have-a-kind-with-a-number.md)).
- What the library does is written to the `log` facade through `logging.rs`
  (the targets, the `conn=N call=M` of each line); the C library installs
  the logger, `kmipkit-ffi/src/logs.rs`, which every binding reaches
  through `kmip_log_set`
  ([decision 0032](decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)).
- `Client::over(transport, version)` accepts any `Transport`, which is how the
  tests run the client against an in-memory server.

### `s2c`
Answering the requests a server sends. Applications implement
`s2c::Handler` (`on_put`, `on_notify`, and optionally `on_query`); *Discover
Versions*, *Query* and *Set Endpoint Role* are answered by the library.

- `s2c::respond(handler, request bytes, now) -> Reply` is the whole logic and
  does no I/O: it decodes the request message, answers every batch item (a
  refusal of the handler, an operation a client does not perform or a payload
  that cannot be read become failed batch items, and the batch stops at the first unless it says
  to continue) and encodes the response. A
  request that cannot be read at all is still answered, with *Invalid
  Message*.
- `s2c::serve(connection, handler)` loops over a `transport::Responder` (a
  connection on which the other end sends the requests: `receive`, `reply`)
  until the server closes it or gives the client role back.
- Requests arrive in two ways. **On the client's connection**:
  `Client::serve(handler)` sends *Set Endpoint Role* and then serves on the
  same transport (`Transport::responder()`; the TLS transport has one, HTTPS
  does not, as the profile makes the client an HTTPS server instead). **On a
  connection the server opens**: `transport::listener::Listener` accepts it,
  over TLS or as HTTPS `POST` requests, in any encoding. Each whole message
  has a deadline there (`ListenerConfig::message_timeout`), and a `Closer`
  ends the connection from another thread.
- A listener must be given a certificate and the authority of the servers it
  accepts: what arrives is key material. Accepting anyone is a separate,
  explicitly named setting for tests.

## How a request flows

```
client.encrypt(&key, data).send()
  → builds protocol::operations::encrypt::EncryptRequest
  → protocol::message wraps it in a request message for the negotiated Version
  → encoded to TTLV (or JSON / XML through codec)
  → transport sends the bytes, returns the response bytes
  → decoded, matched to the request, EncryptResponse returned
  → client returns the ciphertext, or Err(Error::Server{..}) on failure
```

## Outside the library

| Path | Purpose |
|---|---|
| `crates/xtask` | The repository's tooling, run as `cargo xtask <command>`: `check` (the rules of the repository), `extract-spec` and `codegen` ([codegen.md](codegen.md)), `ffi`, `java`, `csharp`, `cpp`, `python`, `go` and `node` (the generated part of the C ABI and of each binding), `doc-examples` ([testing.md](testing.md#the-examples-of-the-documentation)), `operation-pages` (a page for each operation in each language: [testing.md](testing.md#a-page-for-each-operation)), `server-pages` (the tables of a server's page, from the report of its verification: [adding-a-server.md](adding-a-server.md#6-write-it-down)), `measured` (what the pages of the servers say each product makes, as a table of `kmipkit-agility`), `verify` (the verification of a server in the eight languages, compared: [interop.md](interop.md#verifying-a-server-completely)), `changelog` (the packages whose code changed and whose changelog got no line: [CONTRIBUTING](../CONTRIBUTING.md#hard-rules)), `site` (the website of the documentation, from `docs/website/`: [the website](website/README.md)), `release` (the versions, tags and notes of a release: [releases.md](releases.md)) and `branches` (the branch model: [branching.md](branching.md)). |
| `spec/` | Tables extracted from the specification (input to code generation). |
| `vendors/` | Tables of what each vendor's product adds to KMIP, one directory per vendor ([vendors.md](vendors.md)). |
| `profiles/` | The built-in server profiles, one YAML file per product, from which `codegen` writes their Rust ([profiles.md](profiles.md)). |
| `fuzz/` | The fuzzers of everything the library reads from the other end ([testing.md](testing.md#fuzzing)). A project of its own: it needs a nightly compiler. |
| `tests/vectors/oasis/` | The OASIS test cases, unchanged ([testing.md](testing.md#oasis-test-vectors)). |
| `verifications/` | The verification of a server ([interop.md](interop.md#verifying-a-server-completely)): `rust/` is `kmipkit-verify`, built on the library like any other program; `claims/` is what each server's documentation says, as data. One project per language, as in `bindings/`. |
| `crates/kmipkit-probe/` | What measures a server and writes its profile ([probe.md](probe.md)): a library over the public API of `kmipkit`, which the C ABI exposes, and a binary. `command.rs` is the whole command, which the commands of every language call. `method.rs` decides, `cases.rs` has the requests of each setting, `objects.rs` the ledger and the cleanup, `wire.rs` the transcript. |
| `crates/kmipkit-ffi/` | The C ABI ([c-abi.md](c-abi.md)): `extern "C"` functions over the public API of `kmipkit`, with no behaviour of their own. Only this crate, `crates/kmipkit-agility-ffi` and `crates/kmipkit-pkcs11` allow `unsafe`, besides one file of the library (`src/module.rs`). `include/` (the headers) and `src/generated.rs` are generated by `cargo xtask ffi` from the Rust source and from `spec/`. `examples/` are the C examples. |
| `crates/kmipkit-cli/` | The command line `kmipkit` ([cli.md](cli.md)), over the public API of `kmipkit`, `kmipkit-agility` and `kmipkit-probe`. |
| `crates/kmipkit-agility/`, `crates/kmipkit-agility-ffi/` | Crypto-agility ([agility.md](agility.md)): policies, their store and the central server, over the public API of `kmipkit`; and its C ABI, which the packages `bindings/*-agility` use. |
| `bindings/` | The bindings ([java.md](java.md), [csharp.md](csharp.md), [cpp.md](cpp.md), [python.md](python.md), [go.md](go.md), [node.md](node.md)): a small runtime written by hand over the C ABI, and the requests, responses and constants generated by `cargo xtask java`, `csharp`, `cpp`, `python`, `go` and `node` ([decision 0020](decisions/0020-the-bindings.md), [0063](decisions/0063-the-node-binding.md)). Also here: `<language>-agility/`, the same for crypto-agility; `java-spring-boot/` and `csharp-aspnetcore/`, over the bindings of Java and C#; and `go-terraform/`, the Terraform provider ([terraform.md](terraform.md)), over that of Go. |
| `ides/` | The plugins for VS Code and the JetBrains IDEs ([editors.md](editors.md)). |
| `crates/kmipkit-kubernetes/` | The operator and the provider of the Secrets Store CSI Driver ([kubernetes.md](kubernetes.md)), over the public API of `kmipkit`: a project of its own, outside the workspace. `api.rs` has the resources, `kms.rs` what is asked of the KMS, `operator.rs` the reconcilers, `csi.rs` the provider. |
| `crates/kmipkit-pkcs11/` | The PKCS#11 module ([pkcs11.md](pkcs11.md)), a `cdylib` over the public API of `kmipkit`: `lib.rs` has the functions of C, `memory.rs` follows their pointers, `process.rs` keeps the module of the process, `token.rs` turns the objects of the KMS into those of PKCS#11, `operation.rs` has the mechanisms, and `provider/` is what OpenSSL loads as a provider. It reads the configuration file with the source of the command line. |
| `crates/kmipkit-test-server/` | The fake servers of the tests as a program, for the tests of the bindings. |
| `crates/kmipkit-bench/` | The benchmark: the library without a network, against a server that answers at once, and against a KMS ([performance.md](performance.md)). |
| `crates/kmipkit-oasis-player/` | The player of the OASIS test cases ([oasis-player.md](oasis-player.md)): a library and a program over the public API of `kmipkit`, with raw trees. `lib.rs` reads a case, plays it and is the replay double; `compare.rs` has the variations the Profiles permit. |

## Build order

1. Repository skeleton, CI, documentation. *(done)*
2. Spec extraction and generated `spec` module. *(done)*
3. `ttlv`. *(done)*
4. `codec`: XML and JSON. *(done)*
5. `protocol`: messages and credentials *(done)*; attributes *(done)*; managed
   objects *(done)*.
6. A first end-to-end slice: Create, Get and Destroy through TLS and the fluent
   client, to validate the design early. *(done)*
7. The remaining operations, by group. *(done)*
8. HTTPS, and JSON and XML on both transports. *(done)*
9. Server-to-client operations. *(done)*
10. Interoperability testing against real servers. *(done for three
    servers, see [interop.md](interop.md); `verifications/` verifies any
    other server)*
11. The C ABI, generated from the Rust source. *(done)*
12. The Java, C#, C++, Python, Go and Node.js bindings on the C ABI, each with its examples
    and its verification of a server. *(done)*
13. The profile probe, in every language. *(done)*
