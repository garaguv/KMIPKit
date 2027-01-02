# Testing

Tests must check KMIPKit against something **outside** KMIPKit: the
specification, the official test vectors, or a real server. A test that only
checks that the code agrees with itself is of little value.

## Levels

| Level | What it checks | Where |
|---|---|---|
| Unit tests | Small pieces of logic, edge cases, error paths. | `#[cfg(test)] mod tests` next to the code, or a `tests.rs` beside the module. |
| Specification examples | The encoding examples printed in the Profiles. | `crates/kmipkit/tests/profiles_examples.rs` |
| OASIS test vectors | Encoding of real KMIP messages from the official test cases, and their typed model. | `crates/kmipkit/tests/oasis_vectors.rs`, `oasis_messages.rs`, `oasis_attributes.rs`, `oasis_objects.rs` and `oasis_operations.rs`, vectors in `tests/vectors/oasis/` |
| Client tests | The client end to end against a small KMIP server written with the same `protocol` types: negotiation, operations, credentials, failures. | `crates/kmipkit/tests/client.rs`, server in `tests/fake/mod.rs` |
| Transport tests | The same server behind a real TLS listener on localhost, with certificates made by the test: verification, client certificates, minimum TLS version, timeouts. For HTTPS, a small HTTP server written for the tests, which checks the requests against the *HTTPS Profiles* and answers as real servers may (keep-alive, close, chunked); every encoding on both transports. | `crates/kmipkit/tests/tls.rs`, `crates/kmipkit/tests/https.rs` |
| Asynchronous client | The client of the feature `tokio` against the same loopback servers (`tests/servers/mod.rs`): the calls, batches, reconnection and retries, timeouts, the pool between tasks, the trace, and both transports in every encoding. Run by `cargo test --workspace` (the default feature of `kmipkit-ffi` turns `tokio` on for the whole workspace), or `cargo test -p kmipkit --features tokio`. | `crates/kmipkit/tests/aio.rs` |
| Stack | No call of the C library uses more than three quarters of the stack it makes ready on Windows, in debug and in release, with the messages as deep as the limits allow ([the measures](evaluating/stack.md)); a thread of Windows left as a JVM leaves it gets its stack back; Java reads answers of 64 levels in such threads. | `crates/kmipkit-ffi/tests/stack.rs`, `src/stack.rs` there, `DeepAnswersTest` in `bindings/java` |
| Logs | Nothing is written until the logs are turned on; then a key's whole life at `trace`, over TTLV, JSON and XML, and none of its secrets in any line, as text, hexadecimal or base64; the levels, the targets and `conn=N call=M`. The C library's tests add the environment variables, the file and a function of the program; each binding's run the same through its language's own logging, or the function of the program in C# and C++; those of `kmipkit-probe` and `kmipkit-verify`, the two variables in the programs. Turning them off or changing them from inside a line, with lines in flight and while the process ends never hangs, and no line goes astray. No function of the program (a logger, a trace, a transport) is called with a lock of the library held, and no words of a server, in any error, start a line or pass for a hint of the library's. | `crates/kmipkit/tests/logs.rs`, `crates/kmipkit/tests/program_functions.rs`, `crates/kmipkit-ffi/tests/logs.rs`, `crates/kmipkit-ffi/tests/c/logs.c`, `bindings/python/tests/test_origin_and_logs.py`, `bindings/go/origin_test.go`, `OriginAndLogsTest` in `bindings/java`, `ServeAndDiagnosticsTest` and `ProcessTest` in `bindings/csharp`, `bindings/cpp/tests/test_serve_diagnostics.cpp`, `tests/logs.rs` of `crates/kmipkit-probe` and `verifications/runners/rust` |
| Batch tests | Several requests in one message against the fake server, in every version: answers matched by identifier or position, stopping or continuing after a failure, credentials, the asynchronous indicator and pending answers. | `crates/kmipkit/tests/batch.rs` |
| Server-to-client tests | `s2c::respond` as a pure function (unit tests in `src/s2c/tests.rs`), and the two ways requests arrive, over real connections: on the client's connection after exchanging roles, and on a listener over TLS and HTTPS in every encoding. The server's part is played by this library's own client. | `crates/kmipkit/tests/s2c.rs` |
| Interoperability | A real server. Opt-in, because it needs one: see [interop.md](interop.md). Three [have been tested](interop/README.md). | `crates/kmipkit/tests/interop.rs` |
| OASIS streams in parts | The streams of `TC-STREAM-*` and of `CS-BC-M-GCM-3`, sent again by data in parts, field by field, in 2.0, 2.1 and 3.0. Three differences, none of which KMIP forbids: a request without data, only to begin or to end, is not sent, and its mark goes on the first or the last that has data; `CS-BC-M-GCM-3` repeats the *Cryptographic Parameters* in its last request, which only a *Hash* has to do; `TC-STREAM-ENC-1` leaves the *Block Cipher Mode* to the key, which data in parts refuses, and is sent with `first_part`, `next_part` and `last_part`. | `crates/kmipkit/tests/oasis_parts.rs` |
| OASIS case player | The player of the OASIS test cases against a server ([oasis-player.md](oasis-player.md)), with no server: a replay double that answers what each case says passes the 595 cases that are read; one that answers anything else fails at that item; every item of every response, changed or left out, is a difference unless the Profiles permit it. | `crates/kmipkit-oasis-player/tests/replay.rs`, `src/compare.rs` there |
| Client profiles | The library's client sends, with its typed requests, the mandatory OASIS cases of each client profile of KMIP Profiles, over TLS set as their authentication suites ask, and what it offers in the handshake is only what those list ([client-profiles.md](client-profiles.md)). `cargo xtask check` fails if that page names a test or a case that does not exist. | `crates/kmipkit-oasis-player/tests/client_profiles.rs` |
| Verification of a server | Everything KMIP defines, tried against a real server and written as a report: some 620 checks per configuration, the same from Rust, C, Java, C#, C++, Python, Go and Node.js. Not a test of the library alone: it measures the server too. `cargo xtask verify` runs them against a server and compares what they say; with `--published`, on the packages of the registries and not on the sources. `cargo xtask check` fails if the catalogues of tables and rows differ. | [`verifications/`](../verifications/README.md) |
| The comments of that verification | What the comment above each check says that it sends: every check runs against the test server, and what the server received is compared with `verifications/catalog/checks.txt`, from which `cargo xtask check-comments` writes the comments in the eight languages. | `verifications/runners/rust/src/recorded.rs` |

## Specification examples

`profiles_examples.rs` copies, verbatim, every XML and JSON example of KMIP
Profiles §5.4.1 and §5.5.1 (identical in 2.0, 2.1 and 3.0). All spellings of an
example must decode to the same item. Two examples are deliberately expected to
fail: a KMIP 1.x tag (`PrivateKeyTemplateAttribute`) and a vendor tag known only
by name (`WELL_KNOWN_EXTENSION`).

The examples contain two mistakes, recorded in the test:

- the JSON *Structure* example repeats `ProtocolVersionMajor`;
- the *Date-Time* examples `0x000000003a505520` and
  `2001-01-01T10:00:00+10:00` are presented as the same value, but are ten
  hours apart (`0x3a505520` is 2001-01-01T10:00:00Z).

## OASIS test vectors

The KMIP Profiles and Test Cases documents ship with 609 XML files (2.0, 2.1 and
3.0), each a sequence of request and response messages; they are copied
unchanged in `tests/vectors/oasis/` (provenance in its README).
`oasis_vectors.rs` checks every message:

1. the XML decoder reads it;
2. writing it back as XML gives the same elements, types and values (hex case
   and the order of mask bits aside; a function or a return code of PKCS#11,
   which the cases have by name, is written as [its number](codegen.md#the-values-of-pkcs11));
3. it survives TTLV, XML and JSON round trips unchanged.

`oasis_messages.rs` then reads every message into the typed model
(`RequestMessage`, `ResponseMessage`) and writes it back; the result must be the
same tree, field for field and in the same order. Here a payload is compared
as raw fields; `oasis_operations.rs`, below, reads each into the type of its
operation.

Values that depend on the server are placeholders. Text placeholders
(`$UNIQUE_IDENTIFIER_0`) are valid as they are; `$NOW`, `$NOW±N` and Byte String
placeholders (`$KEY_MATERIAL`) are replaced with fixed values before decoding.

### Known deviations

A vector is never skipped silently. Messages that use names the specification
does not define must fail with an error listed in `KNOWN_DEVIATIONS`, and every
listed error must still occur:

| Error | Files | Why |
|---|---|---|
| `unknown value "NotAuthorized"` | `TC-DLOGIN-*-20/21` | Result Reason `0x39` is spelled *Not Authorised* in 2.0, 2.1 and 3.0. |
| `unknown mask bit "ContentCommitment"` | `TC-CERTATTR-1-*`, `TC-PKCS12-*` | Cryptographic Usage Mask `0x40` was *Content Commitment* in KMIP 1.x; it is reserved since 2.0. |

Today 7,429 of 7,460 messages pass and 31 are known deviations.

The typed model rejects three more messages, listed in `oasis_messages.rs`:

| Error | File | Why |
|---|---|---|
| `Batch Item has no Unique Batch Item ID` | `TC-ASYNC-2-21` | A 2.1 request with two batch items and no identifiers; they are required when *Batch Count* is greater than 1. |
| `Batch Item has no Result Status` | `TC-ASYNC-9-21` | A response batch item with only an *Operation*; *Result Status* is required. |
| `Result Reason Unknown Object Group does not exist in KMIP 3.0` | `TC-MD-6-30` | Value `0x4A` is *Unknown Object Group* in 2.1 and reserved in 3.0. |

The other 7,426 messages round-trip through the typed model.

`oasis_attributes.rs` does the same for every attribute in the vectors (inside
*Attributes*, *Common Attributes*, *Private/Public Key Attributes*, *New
Attribute* and *Current Attribute*): all 5,444 decode into a typed
`Attribute`, none as `Attribute::Other`, and re-encode to the same item. There
are no known deviations.

`oasis_objects.rs` does it for every managed object (*Symmetric Key*,
*Private Key*, *Certificate*, *Split Key*, ...): all 706 decode into a
`ManagedObject` and re-encode to the same item, and the 39 transparent keys
among them decode into their own `KeyMaterial` layout, none as
`KeyMaterial::Other`. There are no known deviations. The vectors have no DH,
EC or Seed transparent keys and only one kind of 3.0 credential object; those
are covered by unit tests only.

`oasis_operations.rs` reads the payload of every batch item into the request
or response type of its operation and writes it back: 8,407 payloads of
57 operations. The other 7 a client sends (*Decapsulate*, *Encapsulate*, *Get
Usage Allocation*, *Obtain Lease*, *Re-Provision*, *Set Endpoint Role* and
*Validate*, which no vector has) and *Notify* and *Put* are tested only by the unit
tests and by `client_calls.rs` and `s2c.rs`. No payload of the vectors
belongs to an operation the library does not have. It has one known deviation:

| Error | Files | Why |
|---|---|---|
| `unexpected Certificate Request in Request Payload` | 8 payloads of *Certify* and *Re-certify* in 2.x vectors | They carry the certificate request in a *Certificate Request* Byte String, as KMIP 1.x did; since 2.0 the field is *Certificate Request Value*. |

Where the vectors are more permissive than the tables without contradicting
them, the types follow the vectors and their documentation says so: responses
without the fields of an ephemeral result, *Process* returning its correlation
value, *Set Constraints* without constraints, *Object Defaults* with an
*Object Types* list.

`client_calls.rs` checks the other end of the operations: in every version,
one fluent call per operation reaches the server with that operation's value,
and the set of operations sent equals the set the generated tables define for
the version (except *Notify* and *Put*, which only servers send).

## The fake server

`tests/fake/mod.rs` is a small KMIP server: it decodes
requests and encodes responses with `protocol`, and keeps objects in memory
with their attributes and state. It is
not an independent implementation, so it proves nothing about encoding (the
vectors do that); it exists to test what the vectors cannot: the client's
behaviour over a conversation (negotiation, credentials, error reporting) and
the transport.

A negative test must show that its server works: `tls_older_than_1_2_is_refused`
first connects a lenient OpenSSL client to the TLS 1.1 server, then checks that
KMIPKit refuses it.

The same servers are a program, `kmipkit-test-server`
(`crates/kmipkit-test-server`), which the tests of every binding start, and
which serves for a first request by hand when there is no KMIP server
around ([README](../README.md#try-it-now-without-a-kmip-server)):

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

It writes `ca.pem`, `client.pem`, `client.key`, `server.pem` and
`server.key` in that directory, and `client-encrypted.key`, the client's
key encrypted with the passphrase `kmipkit test passphrase` (for the tests
of the key passphrase setting), and two revocation lists, `ca.crl`, with nothing in it, and
`revoked.crl`, with the server's certificate, prints `ready <TLS port> <HTTPS port>`
(KMIP 2.1 in TTLV over TLS on the first; KMIP 3.0 and 2.1 over HTTPS on the
second), and answers each line it reads on its standard input with
`stored <n>`, the number of objects it holds, so that a test can tell it
cleaned up. It ends when its input is closed. It answers *Create* (of
symmetric keys), *Register*, *Get*, *Get Attributes*, *Locate*,
*Activate*, *Revoke*, *Deactivate*, *Destroy*, *Add*, *Set*, *Modify* and
*Delete Attribute*, *Re-key*, *Re-key Key Pair*, *Encrypt*, *Decrypt*,
*Discover Versions* and *Query*, and
refuses everything else with *Operation Not Supported*. Its answer to
*Query* lists those operations, but *Deactivate*, and says nothing of who it is. It keeps its objects in
memory and checks no permission; its *Encrypt*
and *Decrypt* are the same XOR of the data with the key: enough to see a
round trip, nothing more ([what it does refuse](#a-strict-server)). In a batch, their data may be the output of the
last *Encrypt* or *Decrypt* before them, and a request marked *Ephemeral*
is answered without what it asked to leave out. It is not a KMIP server to use for anything
else; what it does exactly is in the comment at the top of
`crates/kmipkit/tests/fake/mod.rs`.

With `--echo` after the directory, it also starts a third server and prints
its port on a second line, `echo <port>`, after the first (which stays the
same). That one reads JSON or XML straight over TLS, KMIP 2.1 only, and
answers every request, *Discover Versions* included, with a failure whose
message is the request as it arrived: the tests of every binding connect to
it with one version and read the message of the error to see what their
client wrote on the wire for each setting of
[profiles.md](profiles.md#every-point-where-servers-differ), through the
whole path a program's request takes.

With `--unreadable` (with or without `--echo`), it also starts a server
that answers every request straight over TLS, in the encoding of the
request, with a message that arrives whole and cannot be read, and prints
its port on a line of its own, `unreadable <port>`, after the others. In
JSON and XML the answer has a tag KMIP does not have (`NoSuchTag`) with the
value `hunter2`; in TTLV, an item of a type TTLV does not have. The tests
of `keep_unread_answer` in every language
([diagnostics.md](diagnostics.md#an-answer-that-cannot-be-read)) send to
it, and check that `hunter2` is kept only when asked and is never in what
an error prints. The same server is `servers::serve_unreadable` of the Rust
tests and `KMIP_TEST_UNREADABLE_PORT` of `abi.c`.

With `--other-identifier` (with or without the others), it also starts a
server like the first, over TLS, whose answers name another object than
their request did: a *Unique Identifier* `id` the request named comes back
as `id-other`; *Create* and *Register* are answered as they are, so a test
can make a key and see every request about it answered about another. It
prints its port last, on a line of its own, `other-identifier <port>`. The
tests of `identifier_check` in every language
([decision 0029](decisions/0029-a-response-names-the-object-of-its-request.md))
send to it. The same server is `servers::serve_other_identifier` of the
Rust tests and `KMIP_TEST_OTHER_IDENTIFIER_PORT` of `abi.c`, which also
has `KMIP_TEST_TRICKLING_PORT`, a server that answers a byte at a time
(`servers::serve_trickling`), for `exchange_timeout_ms`.

To the line `post-quantum` on its standard input it answers
`post-quantum <port> <n>`: the port of a server like the first but of
KMIP 3.0, started the first time, and how many objects it holds. That one
also makes ML-DSA-65 and ML-KEM-768 key pairs, signs, verifies,
encapsulates and decapsulates, derives a key with *HMAC* and encrypts with
AES-GCM, all of it for real, with the program `openssl`. The port is 0, and
there is no server, if that program is missing or older than 3.5: the tests
are then skipped, and say so. The example of
[post-quantum keys](post-quantum.md) of every language runs against it and
must print what that page shows. The same server is
`servers::serve_post_quantum` of the Rust tests.

To the line `signing` it answers `signing <port> <n>`: the port of a server like
the first whose EC, Ed25519, Ed448 and RSA key pairs and signatures are real,
started the first time, and how many objects it holds. To
`receive <jwks> <token>` it answers `receive <sub>`, or `receive refused`: it
verifies the token with the JWK Set alone, with the library josekit, so
that a language without a JOSE library of its own (C, C++) has an independent
one. The tests of [signing tokens](jwt.md) of every language use the first, and
the second or a library of the language; `docs/jwt/vectors.txt` has the examples
of the RFCs.

That server also signs *Digested Data* and decrypts with RSA-OAEP. To `verify <hash>
<padding> <public> <message> <signature>`, the last three in hexadecimal and the padding
`pss` or anything else, it answers `verify yes` or `verify no`: OpenSSL has verified
the signature, for the tests of [keys of the platform](platform-keys.md) in C and C++,
which have nothing else to do it with. To `digests` it answers `digests <n>`: how many
digests that server has been asked to sign, and not messages.

To the line `envelope` it answers `envelope <port>`: the port of a new server that has the KMS key
of the [vectors of suite 2](envelope/format.md#test-vectors) and encrypts for real, so that every
language opens them.

To the line `shortcuts <words>` it answers `shortcuts <port>`: the port of a new server with
what the [calls that programs use most](shortcuts.md#what-programs-use-most) need, done well
(`plain`) or as the words say, separated by commas (`fake::daily::server`). With `post-quantum` its keys are post-quantum too, and
the port is 0 if this machine has no `openssl` 3.5 or later. OpenSSL makes no keys of X25519MLKEM768
and SECP256R1MLKEM768 outside TLS, so the server makes them of an ML-KEM-768 key and one of the
curve, in the order of the draft of TLS; and it signs no hash for ML-DSA, so the server gives it the
message of HashML-DSA ready (FIPS 204, algorithm 4). HashSLH-DSA is not tried, nor does OpenSSL give
the seed of an SLH-DSA key back.

To the line `wraps <how>` it answers `wraps <port>`: the port of a new server whose Gets
wrap for real, and it writes `wrapping-key.pem`, the public key of a cloud, beside the
certificates. `well` is a server that wraps as KMIP says; `in-clear` gives the key without
wrapping it; `only-with-aes` refuses to wrap with a public key. To
`opens <port> <cloud> <id> <hex>` it answers `opens yes <n>` or `opens no <n>`: whether the
cloud (`aws`, `azure` or `google`) finds the key `id` of that server in what was wrapped, and
how many objects the server holds. They are for the tests of
[taking a key to a cloud](byok.md) of every language.

To the line `transfer <how>` it answers `transfer <source port> <target port>`: two new
servers, the first with some objects of each kind and the second with the key that
wraps them on the way. With `import` both have *Export* and *Import*, and with `register`
they have neither. To `holds <port>` it answers `holds <n>`, how many objects one of the two
has. They are for the tests of [moving keys to another server](transfer.md) of every language.

To the line `references` it answers `references <port>`: a new server, of KMIP 3.0, that names
every object by a *Reference* and wants it back so. That of `links-by-name` is the same, and
its links say the *Name* of the object they lead to. They are for the tests of
[crypto-agility](agility.md) of every language. To `refers <port>` it answers `refers <n>`: the
server at that port, one of those it started, does as that of `references` from then on, and
holds `n` objects. It also asks AES-GCM for its *IV Length*. It is what
`verifications/tests/examples/check-examples.sh` runs the examples of every
language against: each has to end well, and to leave nothing.

With `--identity 'VENDOR|NAME|VERSION'` (with or without the others, as
many times as needed), it also starts, for each, a server like the first,
over TLS, whose answer to *Query Server Information* says it is `VENDOR`
(*Vendor Identification*), named `NAME` at `VERSION` (*Server Name* and
*Server Version*); an empty part is left out. It prints the port of each
on a line of its own, `identity <port>`, last, in the order given. The
tests of detecting a server's profile in every language
([profiles.md](profiles.md#detecting-the-profile-of-a-server)) start it
with `--identity 'cosmian|Cosmian KMS|5.30.0'` (a known product at a known
version), `'cosmian|Cosmian KMS|5.31.0'` (a known product at another
version), `'acme|Acme KMS|1.0.0'` (an unknown product) and
`'example|Example KMS|1.2.0'` (the product of the example profile,
`crates/kmipkit/tests/profile-files/example-kms.yaml`, which they load at
run time). The Rust tests set the same on `FakeServer::identity`.

It also takes orders, one a line on its standard input, and answers each
with a line. The last three are for the tests of the probe:

| Order | What it does | Answer |
|---|---|---|
| `operations` | Starts a server over TLS, in TTLV, JSON or XML, that has the whole answer of every operation and gives it to a request that is that of [the list](#every-operation-with-every-field) (`servers::serve_operations`). | `operations <port>` |
| `deep LEVELS` | Starts a server over HTTPS whose every answer has that many levels of structures, in the encoding of the request (`servers::serve_deep`): what the tests of the [stack of the caller's thread](evaluating/stack.md) ask. | `deep <port>` |
| `garbles TAG...` | Has the servers of `--identity` answer *Get Attributes* with a value of another type in those attributes (`State`), until the next such order; without any, as they were. | `garbles` |
| `watch HOW` | Starts a server that keeps what it saw of each connection, over TLS or HTTPS, in the encoding of the request; it has one object, the policy `orders`. `HOW` is `plain`, or what it does wrong: `silent`, `closes-2`... (`watching::How`). The tests of the settings of a connection use it. | `watch <port>` |
| `seen PORT WHAT` | Asks such a server what it saw: `connections`, `requests`, `asked HEX` (whether a request had those bytes), or what the last *ClientHello* offered (`versions`, `suites`, `ciphers`, `groups`, `signatures`, `name`, `session`). | `seen <answer>` |
| `probe WORDS` | Starts a server, over TLS and over HTTPS, that departs from KMIP in the ways `WORDS` says: those of the line `server` of a scenario ([below](#the-profile-probe)). | `probe <tls port> <https port>` |
| `state <tls port>` | Says what that server holds: whether the objects that were there before are as they were, how many objects of the probe can still be used, how many records of destroyed ones there are, and the operations it was asked for. | `state <untouched or TOUCHED> <live> <records> <operations>` |
| `replay DIRECTORY` | Plays back the transcript of Eviden KMS (formerly Cosmian KMS) with the Rust library and writes `profile.yaml` and `report.md` in the directory, for the command of each language to be compared with. | `replayed` |

In the Rust tests the server is `Deviant`, in
`crates/kmipkit/tests/deviant/mod.rs`, with the list of departures.

### A strict server

What KMIP demands and a real server may forgive, the fake server refuses. So a
request that only a lenient server takes fails in the tests and in the examples
of the eight languages, before a user finds it:

| What it refuses | KMIP 2.1 |
|---|---|
| AES-GCM without a *Tag Length*, in the request or in the key's own *Cryptographic Parameters* | §4.16 |
| The same without an *IV Length*, once told so by `refers <port>`: the cases of OASIS leave it out | §4.16 |
| *Encrypt* in a mode that needs an IV, without one and without *Random IV* | §6.1.17 |
| CBC without a *Padding Method*: some servers pad then and some do not | §4.16, which gives no default |
| A signature with PSS whose mask is not of SHA-1, if the request does not say its hash | §4.16 |
| *Get* in a *Key Format Type* that the key does not have | §6.1.19 |
| A *Name* that another object has, also in the two keys of a new pair | §4.32 |
| *Destroy* of an Active key, *Activate* of one that is not Pre-Active, and *Encrypt* or *Decrypt* with a key that is not Active | §4.57, §6.1.15 |

A destroyed object leaves its record: its attributes can be read, and *Get* is
answered *Object Destroyed* (§6.1.15).

What one product does otherwise is a field of `FakeServer`, off by default, whose
comment says whose it is: `repeats_names`, `assumes_tag_length`, `makes_ivs` and
`refuses_wrapped_raw` are of Eviden KMS 5.30.0. A test that is about that product
turns it on. A new field is written the same way: the default is the standard.

A request that is wrong is always answered: a cipher, a length or an IV that it
does not take is a refusal, and the server goes on.

`ci.yml` also runs the Rust verification program against it: every suite but `kmip`,
`post-quantum`, `oasis` and `load` with `verifications/tests/check-suites.sh`, where each check that runs has to pass (and where a public
key that is none, of the line `suites spoiled`, has to be a *library error* in the report), and the part
`algorithms` of `kmip` with a script that allows a refusal:

```bash
cargo build -p kmipkit-verify -p kmipkit-test-server
crates/kmipkit-test-server/verify.sh target/debug/kmipkit-test-server \
    target/debug/kmipkit-verify --suite kmip:algorithms
```

What the server does not have it refuses, and the report says so. A wrong result, an
error of the library or a lost connection fails the job. The rest of `kmip`, and
`post-quantum`, do not run there: the server imitates only some of what they ask for,
so they do not pass whole.

It does not refuse everything that KMIP does. It says nothing of GCM without an *IV
Length*, which KMIP 2.0 and 3.0 do not ask for.

## The OASIS case player

`crates/kmipkit-oasis-player` sends the same 609 files to a running server
and compares its responses with theirs ([oasis-player.md](oasis-player.md)).
Its own tests need no server:

- `tests/replay.rs` plays every case over TLS against the **replay
  double**, which answers what the case says. The 595 cases the library
  reads pass, and the double checks each request too. The 14 that are not
  read (they have the two names of the [known deviations](#known-deviations))
  are listed with the reason. Then a double that answers something else: the case
  fails, at the step and the item the test names. Then the program: its
  report, its status, and `--expect-fail`.
- `src/compare.rs` changes every item of every response, and leaves each
  out, one at a time. Each must be a difference, unless a rule of KMIP
  Profiles 2.1, section 4.1, says the server may choose it.

A new rule of comparison goes into the constants of `compare.rs`, into the
table of [oasis-player.md](oasis-player.md#how-a-response-is-compared) with
its words in the Profiles, and into the test that restates it.

## The profile probe

`crates/kmipkit-probe/tests/` runs [`kmipkit-probe`](probe.md) with no real
server:

- **`scenarios.rs`** and `scenarios/`: how a run must end against each kind
  of server, one file per case, [with its format](../crates/kmipkit-probe/tests/scenarios/README.md).
  The tests of the probe in Rust, C, Java, C#, C++, Python, Go and Node.js read the
  same files.
- **`imitated.rs`**, against the server above. With the departures of
  Eviden KMS the probe must write the built-in profile of Eviden KMS
  (but `extension_names`, which needs a server that certifies); with none,
  an empty one; with each alone, its setting; and where no value works, say
  so. The same tests compare the objects of the server before and after:
  when the run ends, when it is stopped, when it panics, when an answer is
  lost and when the process is killed and `--cleanup` finishes. They do it
  too with a *Locate* that gives every object whatever the name, with one
  that gives objects with another name, and with the names refused: no
  *Revoke* or *Destroy* may be received for an object that is not the
  probe's. Nor for one whose identifier a creating answer gave and that has
  another name or another type. And with a ledger that cannot be written, or
  of another server, or that its run did not write so: no object is made, or
  touched. With `--read-only` the server must receive only operations that
  read.
- **A stop at any moment**, in every language, with a server that is slow to
  accept a connection and to make a key (`probe slow`): before the call,
  while it connects, while the key is made, from the progress function, many
  times, and at the end of the program where the language has it. The same
  is asked of the command with signals.
- **`replay.rs`** plays back `transcripts/cosmian-kms-5.30.0.jsonl`, a run
  against the real Eviden KMS, and needs the same settings as the
  built-in profile, `extension_names` included. A change in what the probe
  asks makes it fail until the transcript is recorded again:

  ```bash
  kmipkit-probe --host localhost ... --vendor cosmian --transcript FILE
  ```

  The transcript has no credential and no key material, and a test checks
  it.

## Fuzzing

`fuzz/` has twelve fuzzers ([cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz))
for everything the library reads from the other end: the three encodings,
messages, the payload of every operation in every version, the whole
client against a server that answers anything, the client answering a
server, HTTP and the framing of messages on a stream; and the server
profile files a program loads (`profiles`), which start from the profiles
of the repository; sealed data of envelope encryption (`envelope`), from
its test vectors; and the file with the address of a key that the PKCS#11 module
reads (`address`). Whatever arrives, a
call ends in a response or in an error, never in a panic: that is what
lets other languages call the library through C.
[`fuzz/README.md`](../fuzz/README.md) has the list and how to run them.

They start from the OASIS vectors, so that the fuzzer changes one thing in
a real message instead of having to find by chance what a message is.
CI runs each for twenty seconds on every pull request and every push to
`main`, `release/*` and `hotfix/*`, and for ten minutes every night
(`fuzz.yml`). Every run starts from the corpus the
last nightly run kept (a cache that only the nightly run writes, after
reducing each fuzzer's corpus with `cargo fuzz cmin` to the inputs that
still reach new code, so that it does not grow every night), plus the
seeds; inputs are up to 16 KiB, twice the longest HTTP line the library
accepts, so that a line too long is tried. An input that makes a fuzzer
fail is kept with the run.

`cargo xtask check` fails if an operation is not in the fuzzer of payloads.

## The examples of the documentation

A sample that is shown and not built is a sample that will stop being
true. The code blocks of the documentation are checked, but for those in
other languages than Rust on the pages common to all (`docs/envelope.md`,
`docs/certificates.md`): each binding checks its own guide, folder and READMEs.

| Language | What is checked | By |
|---|---|---|
| Rust, fragments | Every ```` ```rust ```` block of `README.md`, of `docs/` and of the READMEs of `crates/kmipkit` compiles. | `cargo xtask doc-examples` copies each into `crates/kmipkit/tests/doc_examples.rs`, in a function that declares the names a fragment takes for granted (a `client`, a `tls`, a `key`: the list is at the top of `crates/xtask/src/doc_examples.rs`). The file is built with the other tests; nothing in it runs. |
| Rust, whole programs | A block preceded by the line `<!-- example: crates/kmipkit/examples/<name>.rs -->` is that file, to the letter. | `cargo xtask doc-examples` writes the block from the file, and cargo builds the file with the other examples. |
| Rust, every call | [`rust/operations.md`](rust/operations.md) lists the call of every operation. | `cargo xtask doc-examples --check` fails when a method of `Client` that starts a call is not in it. |
| C | Every ```` ```c ```` block of `docs/c-abi.md`, of `docs/c/` and of the READMEs of `crates/kmipkit-ffi` compiles against the header with the repository's warnings; a block marked `c-example` is the file it names, to the letter; the outputs shown are what `tests/c/guide.c` and the examples print, run with the sanitizers; every name of the header is in the guide. | `cargo test -p kmipkit-ffi` ([below](#the-c-abi)) |
| Java | Every block of `docs/java.md`, of `docs/java/` and of the READMEs compiles, and so does every program of `bindings/java/examples`, with every warning an error; a block marked `java-example` is the file it names; the outputs of the examples and the errors shown (`error`, `error-hint`) are what the programs and the library say; every operation, setter and kind of error is in the guide. | `GuideTest` and `ExamplesTest` in `bindings/java` ([how](java/internals.md)) |
| C# | Every program of `bindings/csharp/examples` builds with warnings as errors; twenty run against the test server, and what six of them print is what their page shows (`<!-- output: ... -->`). Every block of `docs/csharp.md`, of `docs/csharp/` and of the README compiles. | `GuideTest` and `ExamplesTest` in `bindings/csharp` ([how](csharp/internals.md#how-it-is-tested)) |
| C++ | Every program of `bindings/cpp/examples` builds with the tests; those that the test server can answer run against it. The blocks of `docs/cpp.md`, of `docs/cpp/` and of the README compile; a block marked `cpp-example` is the file it names. | The tests `guide` and `test_examples` in `bindings/cpp/tests` ([how](cpp/internals.md#testing)) |
| Java, C#, C++, Python, Go and Node.js, crypto-agility | Every block of `docs/<language>/agility.md` and of the README of `bindings/<language>-agility` is compiled or type-checked; a block marked as an example is the file it names. | `GuideTest` (Java, C#), `test_guide` (C++), `test_guide.py` (Python), `guide_test.go` (Go) and `docs.test.ts` (Node.js), in `bindings/<language>-agility` |
| Python | The blocks of `docs/python.md`, of `docs/python/` and of the READMEs compile and are type-checked; a block marked `python-example` is the file it names; the outputs shown (`python-output`) are what the examples and `tests/guide.py` print against the test server; every public name is in the guide. | `tests/test_docs.py` in `bindings/python` ([how](python/internals.md)) |
| Go | The blocks of `docs/go.md`, of `docs/go/` and of the READMEs compile against the package (`go vet`); a block marked `go-example` is the file it names; the outputs (`go-output`) and errors (`go-error`, `go-error-hint`) shown are what the examples and the library say; the modules shown (`go-module`, `go-work`) build; every operation, setting and exported name is in the guide. | `docs_test.go` in `bindings/go` ([how](go/internals.md)) |
| Node.js | The blocks of `docs/node.md`, of `docs/node/` and of the READMEs compile against the package with TypeScript; a block marked `node-example` is the file it names; the outputs shown (`node-output`) are what the examples and the library print; every operation, exported name and error is in the guide. `KMIPKIT_WRITE_DOCS=1` writes the marked blocks. | `docs.test.ts` in `bindings/node/tests` and in `bindings/node-agility/tests` ([how](node/internals.md)) |

After changing a Rust example in a document, run `cargo xtask doc-examples`
and commit what it wrote; CI runs it with `--check` and fails if the file,
or a program shown in a document, is not what the sources say. A block
that cannot compile by nature (pseudocode, a macro's input) is opened
with ```` ```rust,ignore ```` and says why next to it.

### A page for each operation

Each operation has a page in each language, `docs/<language>/operations/`:
`create.md`, `server/put.md`... `cargo xtask operation-pages` makes them, and
CI runs it with `--check`.

| Part of a page | Where it comes from |
|---|---|
| What the operation is for, what can go wrong, related operations | [`docs/operations.yaml`](operations.yaml), written once for the eight languages |
| The call, the fields of the request and the response, the versions | The sources of the library and of the bindings |
| The basic and the advanced example | Written by hand in the page. The command never changes them. |

The command also writes the table of each `docs/<language>/operations.md` and
the operations of the [website's menu](website/SUMMARY.md). What it writes is
between `<!-- generated: ... -->` and `<!-- /generated -->`: do not change it
there. `--check` fails if a page is missing or out of date, or if an example is
not written yet. The examples are compiled as every other block of the guides
(the table above).

Commands shown in the documentation are not checked by a job: whoever
writes one runs it ([CONTRIBUTING.md](../CONTRIBUTING.md#documentation)).

## The C ABI

`cargo test -p kmipkit-ffi` needs a C compiler (`cc`, or the one `CC`
names) and runs only on Unix. What it does, test by test, is in
[c-abi.md](c-abi.md#how-it-is-tested); in short, it:

- compiles `crates/kmipkit-ffi/tests/c/abi.c` with every warning as an
  error and the address and undefined-behaviour sanitizers, and runs it
  against the fake server over TLS on the loopback interface. The program
  is what a C user would write: it is the test of the header as much as of
  the library. A leak is a failure (where the sanitizer detects them:
  Linux);
- compiles every ```` ```c ```` block of `docs/c-abi.md` and of `docs/c/`, so that the guide
  cannot show something the header does not have; checks that a block
  marked `c-example` is the file it names, that the outputs shown are what
  `tests/c/guide.c` and the examples print (run with the sanitizers), and
  that every name of the header is in the guide;
- compiles a C++ program that includes the header, as C++11 and C++17 with
  every warning as an error (if there is a C++ compiler: `c++`, or `CXX`);
- checks that with `KMIP_NO_ASYNC` the header declares nothing of the
  asynchronous pool, and with `KMIP_NO_PROBE` nothing of the probe;
- runs [the probe](#the-profile-probe) from C (`tests/probe.rs`).

A unit test of the crate checks that every hint, as C gives it, names what
the header has, and is the line of `tests/hints.txt` the bindings
translate ([hints](c/errors.md#hints)).

The program also speaks KMIP 3.0, in JSON over HTTPS, with the fake server
that has that version: the types that changed in 3.0 (identifiers, names)
cross to C and back.

`cargo xtask ffi --check` fails if the headers or `src/generated.rs` are not
what the Rust source generates: run `cargo xtask ffi` after changing a
payload or anything `extern "C"`.

## The bindings

Each binding has its tests in its own language and its own workflow
(`.github/workflows/java.yml`, `csharp.yml`, `cpp.yml`, `python.yml`, `go.yml`, `node.yml`), on Linux, macOS and
Windows. All of them run against the same servers: `kmipkit-test-server`
(`crates/kmipkit-test-server`), the fake servers of the Rust tests as a
program, which writes its certificates in a directory, says its ports and
answers how many objects it holds, so that a test can tell it cleaned up.
The tests build it with cargo and are skipped where there is none.

| | Run with | Guide |
|---|---|---|
| Java | `mvn -f bindings/java/pom.xml install` | [java.md](java.md) |
| Java, crypto-agility | `mvn -f bindings/java-agility/pom.xml install`, after the one above | [java/agility.md](java/agility.md) |
| Java, Spring Boot | `mvn -f bindings/java-spring-boot/pom.xml install`, after the two above | [java/spring-boot.md](java/spring-boot.md) |
| C# | `dotnet test bindings/csharp/KmipKit.sln` | [csharp.md](csharp.md) |
| C#, crypto-agility | `dotnet test bindings/csharp-agility/KmipKit.Agility.sln` | [csharp/agility.md](csharp/agility.md) |
| C#, ASP.NET Core | `dotnet test bindings/csharp-aspnetcore/KmipKit.AspNetCore.sln` | [csharp/aspnetcore.md](csharp/aspnetcore.md) |
| C++ | `cmake -S bindings/cpp -B bindings/cpp/build && cmake --build bindings/cpp/build && ctest --test-dir bindings/cpp/build` | [cpp.md](cpp.md) |
| C++, crypto-agility | `cmake -S bindings/cpp-agility -B bindings/cpp-agility/build && cmake --build bindings/cpp-agility/build && ctest --test-dir bindings/cpp-agility/build` | [cpp/agility.md](cpp/agility.md) |
| Python | `pytest` in `bindings/python` | [python.md](python.md) |
| Python, crypto-agility | `pytest` in `bindings/python-agility` | [python/agility.md](python/agility.md) |
| Go | `make -C bindings/go test` | [go.md](go.md) |
| Go, crypto-agility | `make -C bindings/go-agility test` | [go/agility.md](go/agility.md) |
| Node.js | `npm test` in `bindings/node` | [node.md](node.md) |
| Node.js, crypto-agility | `npm test` in `bindings/node-agility` | [node/agility.md](node/agility.md) |
| The Terraform provider | `make -C bindings/go-terraform test`; with `terraform` or `tofu` in `PATH`, the examples with it too | [terraform.md](terraform.md#build-and-test-it) |
| What runs in Kubernetes | `cargo test` in `crates/kmipkit-kubernetes`; one more test with a cluster | [kubernetes.md](kubernetes.md#build-and-test-it) |
| The PKCS#11 module | `cargo test -p kmipkit-pkcs11`; the programs that are installed are tried too | [pkcs11.md](pkcs11.md#how-it-is-tested) |

`cargo xtask java --check`, `csharp --check`, `cpp --check`, `python --check`,
`go --check` and `node --check` fail if the generated part of a binding is not
what the C headers and `spec/` generate. `cargo xtask generate` writes them all, and
`cargo xtask generate --check` checks them all.

## The common tests

What every language has to do the same is in one list,
[`tests/common/cases.txt`](../tests/common/cases.txt): for each case a name, what
is done and what has to happen. Each language has one test for each case, under
the name of the case as that language writes names:

| | The test of `batch_that_is_empty` |
|---|---|
| Rust | `fn common_batch_that_is_empty()` |
| C | `static void common_batch_that_is_empty(void)`, called |
| Java | `void commonBatchThatIsEmpty()` |
| C# | `public void CommonBatchThatIsEmpty()` |
| C++ | `{"common_batch_that_is_empty", ...}` in the list of a suite |
| Python | `def test_common_batch_that_is_empty()` |
| Go | `func TestCommonBatchThatIsEmpty` |
| Node.js | `test('common_batch_that_is_empty', ...)` |

`cargo xtask check` fails when a language lacks a case, has it twice, skips it,
or has one that the list does not name, and when a test does not name the data
that the list has for it. It reads the source and runs nothing: what that does
not prove is in [decision 0081](decisions/0081-one-list-of-tests-for-every-language.md).

To add a case, in the same change as the behaviour:

1. Write it in the list. Its first lines say how, and `row` is the start of a row
   of [what each language has](languages.md). If it can be said with data (an
   input and what it gives), put it in `data`, and every test reads it.
2. Write its test in the eight languages. One that does just that already is
   renamed, not written again. Most are in the file `common_cases` of each
   package.
3. If the platform of a language cannot have it, try it first. Then `except` names
   the language and the note of [what each language has](languages.md#notes) that
   says why.
4. Run `cargo xtask common-tests`, which writes in that page the cases of each
   row, and `cargo xtask check`.

A case says `server none` if it needs none, or a transport of the test's own;
`server test` if it needs `kmipkit-test-server`; and `server any` if any server of
KMIP will do. The last ones are not tests of a package but checks of the
[verification programs](../verifications/README.md), and `xtask check` does not
look for them here. What only repeats a decision of the C library, which seven
languages share, needs no case: a test of the C library is enough.

### Every operation, with every field

Five of the common tests go over all the operations of KMIP 2.0, 2.1 and 3.0.
What they send and read is in one list,
[`operations.txt`](../crates/kmipkit-ffi/tests/operations.txt): for each
operation and version, the fields of the request and of the response, one to a
line, with a value for each; the payload that Rust writes with them; and the
fields that the version does not have, with what the error says.

Each language makes the request with its own class and sends it, with its
client, its pool, its asynchronous pool and in a batch, to the server
`operations` of the [test server](#the-fake-server). That server
gives the whole answer only to a request that is byte for byte that of the
list. Then every field of the answer has to have the value of the list. The same
is done in JSON and in XML, and with the answer of a *Poll*. Without a server,
each payload is made an item, and read from one.

The [shortcuts](shortcuts.md) that `crates/xtask/src/starts.rs` lists are called
with the values of the same requests, and what they make, with the other fields,
goes the same ways.

`cargo xtask ffi` chooses the fields and the values, from the types of the
operations: a new operation, or a new field, comes into the list by itself, and
the test of a language that does not have it fails. The bytes are written by
Rust:

```sh
cargo xtask ffi
for binding in cpp java csharp go; do cargo xtask $binding; done
KMIPKIT_WRITE_TYPES=1 cargo test -p kmipkit-ffi --lib every_operation
```

## Continuous integration

Fifteen workflows in [`.github/workflows/`](../.github/workflows) check
the repository, and five more only a part of it when it changes (below).
Eleven of the fifteen run on
every push to `main` and to the branches releases are made from
(`release/*`, `hotfix/*`: [branching](branching.md#what-runs-where)), on
every pull request and on a schedule (what
breaks without a commit: a new Rust, a new OpenSSL, a new advisory). Of the
other four, `docs.yml` runs on every change but on no schedule, and it also
publishes the website; `branches.yml`, on pull requests only;
`interop.yml`, every night and by hand, never on a change; and
`interop-published.yml`, after a release and by hand. `openssl.yml` runs every day, by hand, and
on a pull request that changes a lock file. The
systems are GitHub's hosted runners for Linux, macOS and Windows
([platforms.md](platforms.md#where-it-is-tested)).

| Workflow | What it checks | Also runs |
|---|---|---|
| `ci.yml` | **Checks**, on Linux: format; Clippy, warnings as errors, on the workspace, on the library without its asynchronous client (`-p kmipkit`), on crypto-agility with it (`-p kmipkit-agility --features tokio`) and on the C library without its asynchronous pool and the probe (`-p kmipkit-ffi --no-default-features`); rustdoc; and the repository rules (`xtask check`, `codegen --check`, `ffi --check`, `doc-examples --check`, `operation-pages --check`, `server-pages --check`, `measured --check`, `check-comments --check`, `verification-table --check`, the changelogs against the code that changed (`changelog --since`), and the branch's name against the versions, `xtask release branch`: [branching](branching.md#what-checks-the-names)). On a pull request, **the sign-off** (DCO) of every commit. **Tests** on Linux, macOS and Windows: the workspace (`cargo test --workspace`, which has the asynchronous client: the default feature of `kmipkit-ffi` turns `tokio` on for every crate of the workspace), then the library without it (`cargo test -p kmipkit`), and its reader of JSON with the feature `arbitrary_precision` of `serde_json`, which another crate of a program may turn on, then crypto-agility with it (`cargo test -p kmipkit-agility --features tokio`: no crate of the workspace turns that feature on), then the stack each call uses, in a release build ([the measures](evaluating/stack.md)). **C** on the three: the library and its examples built as a C program would use them (every warning an error where the compiler is GCC or Clang; `make` and CMake), and, where the system has them, the C verifier, the library installed with `make install` and found with pkg-config, and, on Linux, the library without its asynchronous pool and the probe, tested (`cargo test -p kmipkit-ffi --no-default-features`) and linked by a program. **OpenSSL's FIPS provider**, on Linux: OpenSSL 3.5.9 compiled from its source (pinned by its SHA-256, and cached), its FIPS provider the only one on, and with it the tests of the Rust crates, of the C libraries and of the PKCS#11 module; a test that needs an algorithm it refuses says so and is not tried, and the job fails if the provider is not on. A provider compiled there is not a validated module ([FIPS 140](fips.md)). **The oldest Rust supported** (1.94) builds the workspace and the library without its asynchronous client. Each system brings its own OpenSSL (3.0, 4.x and 3.x today), and every test but those of the FIPS job uses it: no job of this workflow builds with `vendored-openssl`, the OpenSSL of `Cargo.lock` built into the library; the release workflow does, and those of the Terraform provider, of Kubernetes and of the PKCS#11 module ([releases](releases.md#openssl-in-the-prebuilt-libraries)). | Weekly; by hand on a branch (`gh workflow run ci.yml --ref <branch>`) |
| `java.yml` | The generated classes are up to date (`xtask java --check`); the binding's lint, tests and package on the three systems, with Java 25; the verification program builds and starts. | Weekly; by hand |
| `csharp.yml` | The generated C# files are up to date (`xtask csharp --check`); `dotnet build`, `dotnet test` (xUnit against `kmipkit-test-server`) and `dotnet pack` on Linux, macOS and Windows with .NET 10, of the binding and of its package of crypto-agility; the C# verification battery builds and starts. | Weekly; by hand |
| `cpp.yml` | The generated headers and sources are up to date (`xtask cpp --check`); CMake build with warnings as errors, CTest suites and `cmake --install` on the three systems, of the core's package and of that of crypto-agility; the C++ verification program builds and starts. | Weekly; by hand |
| `python.yml` | The generated modules are up to date (`xtask python --check`); ruff and mypy; the tests on the three systems, with Python 3.11 and 3.15; the verification program's own tests, and that it installs and starts. Every package from PyPI is a wheel (`--only-binary :all:`) at the version and SHA-256 of a requirements file: pytest, ruff and mypy from `requirements-dev.txt` (in `bindings/python` and `verifications/runners/python`, with `--require-hashes`), the battery's `cryptography` from `verifications/runners/python/requirements.txt` (the same), and the build backend from `bindings/python/requirements-build.txt` (`--build-constraints`). The repository's own packages are built from the checkout, with `--no-deps`. | Weekly; by hand |
| `go.yml` | The generated files are up to date (`xtask go --check`); gofmt and `go vet`; the tests on the three systems, with Go 1.26 and the current one, and under the race detector on Linux; the examples build; the verification program's own tests, and that it builds and starts. | Weekly; by hand |
| `node.yml` | The generated files are up to date (`xtask node --check`); TypeScript, ESLint and Prettier on the two packages and the battery, that TypeScript 7 is what builds ([why it is said](node/internals.md#two-versions-of-typescript)), and a program that takes the packages as they are published; the tests on the three systems with Node.js 22 and 26, and 24 on Linux; the verification program's own tests, and that it starts. | Weekly; by hand |
| `dependencies.yml` | `cargo-deny` with the policy in [`deny.toml`](../deny.toml): no known vulnerability, only the licences listed, only crates.io; for the workspace, for the fuzzers and for what runs in Kubernetes ([supply chain](evaluating/supply-chain.md#the-policy-and-who-enforces-it)). | Daily |
| `openssl.yml` | **The OpenSSL inside the packages**: that it is of a line with support and the newest of it, by OpenSSL's page (`cargo xtask openssl`: [what to do when it fails](releases.md#openssl-in-the-prebuilt-libraries)); and the tests of the Rust and C libraries, of crypto-agility, of the PKCS#11 module, the command line and the probe with it, since the other workflows use the OpenSSL of each system. | Daily; by hand; a pull request that changes a lock file |
| `fuzz.yml` | The fuzzers of `fuzz/`: twenty seconds each on every change, ten minutes every night, from the corpus the nightly run keeps ([fuzzing](#fuzzing)). | Nightly; by hand |
| `interop.yml` | **The eight verification programs against Eviden KMS 5.31.0** in a container ([`verifications/servers/cosmian`](../verifications/servers/cosmian/README.md)): they must say the same of every check that they run (`cargo xtask verify`), and the summary of the Rust report must be the published one ([the report](interop/cosmian-kms-5.31.0.md#every-check)). Then it runs the suites of what KMIPKit does, `vendor` too. The reports are an artifact of the run. A second job runs the examples of every language against the same server: those of the core (`verifications/tests/examples/cosmian-examples.sh`) and those of crypto-agility (`agility-examples.sh`): a policy, a store of a folder, a central server, a check of what the KMS can do, a rotation, a migration and the certificates that expire in each, and every one must end well. The same job runs them against the test server, which names its objects by References (`verifications/tests/examples/check-examples.sh`). A third job runs the Rust program against the PQCToday KMIP server 0.17.0, which speaks KMIP 3.0 alone, built from its sources at a fixed commit ([`verifications/servers/pqctoday`](../verifications/servers/pqctoday/README.md)): the job fails if the library cannot read more of its answers than when the job was written, or if many fewer checks pass. | Nightly; by hand (`gh workflow run interop.yml`) |
| `interop-published.yml` | **What the registries serve**: the eight verification programs of the tags, built on the published packages out of the repository, against the same server (`cargo xtask verify --published`: [how](../verifications/README.md#the-eight-with-the-published-packages)). Every one must install, build and run, and they must say the same of every check that they run. It waits two hours for a registry that is late, and names it. | When the workflow of a release ends; by hand (`gh workflow run interop-published.yml -f version=1.5.0`) |
| `zizmor.yml` | The workflows themselves: permissions, actions pinned to a commit, injection. | Weekly |
| `codeql.yml` | CodeQL on the Rust code and on the workflows. | Weekly |
| `docs.yml` | **The website** ([how it is made](website/README.md)): mdBook, at a fixed version installed with `--locked`, builds every Markdown file of the repository (`cargo xtask site`), which fails when a file is missing from the sidebar, a link leads to no page or file, or an anchor is not on the page it points to. A push builds every [language](translating.md); a pull request, only what it can break, and nothing if it changes no page and takes no file away. On `main`, a second job publishes the site to GitHub Pages; it is the only job with `pages: write`. | Every change (above), no schedule; on `main` and by hand (`gh workflow run docs.yml`), publishes too |
| `branches.yml` | **branch names**: the pull request comes from a branch name the branch model allows, into a branch that takes it, and a `hotfix/` branch fixes a published version (`cargo xtask branches check`: [branching](branching.md#what-checks-the-names)). | Only on pull requests |

Outside the workflows, SonarCloud's automatic analysis reads `main` and
every pull request: how its findings are handled is in
[security](evaluating/security.md#sonarcloud).

Five run only when what they check changed: `ides.yml`, the plugins of the
[editors](editors.md);
[`vendors.yml`](../.github/workflows/vendors.yml), the files of the vendors: every
`vendors/<short name>/vendor.yaml` is right (`cargo xtask vendor check`), and the eight
languages compile what is made from them and from `vendors/example.yaml`, which has
every block, every type and every key
([`tests/vendors/compile.sh`](../tests/vendors/compile.sh)). It is the only workflow of a pull
request with the file of a vendor alone, which the others ignore
([vendors](vendors.md#what-happens-next));
[`terraform.yml`](../.github/workflows/terraform.yml), the
[Terraform provider](terraform.md#build-and-test-it): its tests, with the oldest
and the newest Terraform and OpenTofu, and its program for each platform, built
as it is released (all in `terraform-build.yml`, which the release workflow calls too)
and tried with Terraform on Linux, macOS and Windows;
[`kubernetes.yml`](../.github/workflows/kubernetes.yml), what runs in
[Kubernetes](kubernetes.md#build-and-test-it): its tests, and its image, built as it
is released (`kubernetes-build.yml`, the same way) and tried in a cluster made with
kind; and [`pkcs11.yml`](../.github/workflows/pkcs11.yml), the
[PKCS#11 module](pkcs11.md#how-it-is-tested): its file for each platform, built as it
is released (`pkcs11-build.yml`, the same way) and driven through its functions, and
OpenSSL, nginx, SSH, Java and `pkcs11-tool` with the one for Linux; as a provider of
OpenSSL, in Python and Node.js on Linux, macOS and Windows; and the one for Linux that links the
system's OpenSSL, without and with [OpenSSL's FIPS provider](fips.md#how-it-is-tested); and AWS's
sample proxy for [external key stores](aws-external-key-store.md) with it.

One more checks nothing of its own:
[`release.yml`](../.github/workflows/release.yml) makes the releases. It runs when the eight above
that a release waits for (CI, Java, C#, C++, Python, Go, Node, Dependencies) have all
succeeded on a commit of `main`, `release/*` or `hotfix/*`, or by hand. It compares the C headers
with those of the last C release (`cargo xtask ffi --since`), builds the
files of each package to release with a Rust, a uv and a hatchling of
fixed versions (the C library on five platforms, each tried: a small C
program built against it and run, or on Windows the DLL loaded; on macOS
x86-64 the program is only built when the runner has no Rosetta; the
Python wheels, each Linux one failing the release unless `auditwheel`
finds it consistent with its `manylinux_2_34` tag, and the Linux x86-64
one installed and imported), and makes the tags, the GitHub release, the
checksums and the attestations
([releases](releases.md#making-a-release)).

No job that checks a change has a real KMIP server: the tests run against the
fake servers, and so do the verification programs: of the suite `kmip`, the algorithms
in Rust, and every other suite but `post-quantum`, `oasis` and `load`. Those servers
are [strict](#a-strict-server), so the workflows of the eight languages (`ci.yml` for
Rust and C) try every change against KMIP as it is written, and not as one product
takes it. Eviden KMS
(KMIP 2.0 and 2.1) and the PQCToday KMIP server (KMIP 3.0) are tested every night
(`interop.yml`), any other server by hand ([interop.md](interop.md)).

The rules the workflows keep, so that a new one keeps them too:

- An action is named by the commit, with the version in a comment, never by
  a tag that can be moved.
- `permissions` are the least the job needs, and a checkout does not keep
  the token (`persist-credentials: false`).
- Pull requests run with `pull_request`, never `pull_request_target`: from
  a fork, with a read-only token and no secret.
- Cargo runs with `--locked`: CI tests the dependencies in `Cargo.lock`,
  not whatever is newest that day.
- No workflow that checks a change has secrets; only the registry jobs of
  `release.yml` do, in their environments
  ([releases](releases.md#environments-and-secrets)).
- Each of `ci.yml`, `java.yml`, `csharp.yml`, `cpp.yml`, `python.yml`, `go.yml` and `node.yml` ends with a job
  `<name> passed` that needs every other job of the workflow: it is the
  check the rulesets require ([branching](branching.md#what-github-enforces)),
  so a job can be added or a matrix changed without touching them. A new
  job is added to its `needs`.

## Performance

`kmipkit-bench` (`crates/kmipkit-bench`) measures how fast the library is,
without a network, against the fake server behind a cache, and against a
KMS ([performance.md](performance.md)). It is not run by CI: the machines of
CI differ from one run to the next, and a number from one would not be
comparable with the next. A change meant to make the library faster is
measured with it before and after, on one machine, and the numbers go in
the commit.

## Rules

- Never disable a test with `#[cfg(any())]` or by commenting it out. Use
  `#[ignore = "reason"]`, which stays visible in the test output.
- Test names describe the behaviour: `revoke_rejects_compromise_date_without_reason_in_2_1`.
- A bug fix comes with a test that fails without the fix.
