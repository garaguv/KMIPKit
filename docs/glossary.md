# Glossary

The words of KMIP, for someone who has never used it, and the words this
project adds. KMIP's own names are written in *italics* in every document,
exactly as the specification writes them. For the ideas behind them, read
[What KMIP is](kmip.md) first.

## KMIP

| Term | Meaning |
|---|---|
| **Attribute** | A named property of a managed object that the server stores with it: *Cryptographic Algorithm*, *Cryptographic Length*, *Name*, *State*, *Activation Date*... Some are set by the client, some only by the server. |
| **Batch** | Several operations in one message. The server performs them in order and answers each; it can be told to stop or to continue after a failure. |
| **Batch item** | One operation inside a request or response message. Every message has at least one. |
| **Client-to-server (C2S)** | An operation the client requests and the server performs. Almost all of them. |
| **Credential** | Who the client says it is, inside the message: a user name and password, a device, a ticket... In addition to the TLS client certificate, which says who the client is when the message has no credential. |
| ***Cryptographic Usage Mask*** | The attribute that says what a key may be used for: *Encrypt*, *Decrypt*, *Sign*, *Verify*, *Wrap Key*... One bit each. A server refuses an operation the mask does not allow. |
| ***Discover Versions*** | The operation that asks which KMIP versions the other end speaks. A client sends it first, to agree on one. |
| **Encoding** | How a message is written: TTLV, JSON or XML. The message is the same; only its spelling changes. |
| **Enumeration** | A field whose value is one of a list the specification defines, each with a number and a name: *Object Type*, *Cryptographic Algorithm*, *Result Reason*. |
| **Extension** | A tag or an enumeration value a vendor adds to KMIP, in the ranges the specification reserves for that (tags `540000` to `54FFFF`, values `8XXXXXXX`). |
| **HSM** | Hardware security module: a device that keeps keys and computes with them inside tamper-resistant hardware. Many have a KMIP interface. |
| ***ID Placeholder*** | Inside a batch, "the object of the operation before": it lets one message create a key and activate it without knowing its identifier yet. |
| **Item** | One node of a message: a tag, a type and a value. A *Structure* is an item whose value is more items, so a message is a tree. |
| **Key block** | The structure a key travels in: its format, its bytes (or its numbers, for a *transparent* key), its algorithm and length, and how it is wrapped, if it is. |
| ***Key Format Type*** | How the bytes of a key are laid out: *Raw*, *PKCS#8*, *X.509*, *Transparent RSA Private Key*... |
| **Key manager**, **KMS** | A server that stores keys and controls who uses them. "KMS" is also the name of several cloud products, which are not all KMIP servers. |
| **Key wrapping** | Encrypting a key with another key, so that it can leave the server protected. |
| **Managed object** | What a KMIP server stores: a *Symmetric Key*, *Public Key*, *Private Key*, *Split Key*, *Certificate*, *Certificate Request*, *Secret Data*, *Opaque Object* or *PGP Key*. KMIP 3.0 adds users, groups and credentials. |
| **Mask** | A field whose value is a set of bits, each with a name: the *Cryptographic Usage Mask*, the *Storage Status Mask*. |
| **Message** | What travels: a request or a response, with a header (the protocol version, credentials, options) and one or more batch items. |
| **Mutual TLS** | TLS in which the client also presents a certificate. It is how a KMIP server knows who is asking: the profiles of KMIP 2.0 and 2.1 require it, and those of 3.0 recommend it. |
| **OASIS** | The standards organisation that publishes KMIP: <https://docs.oasis-open.org/kmip/>. |
| **Operation** | A request the protocol defines: *Create*, *Get*, *Locate*, *Encrypt*, *Destroy*... KMIP 2.0 to 3.0 define 66 between them. |
| **Profile** | A named subset of KMIP, with the test cases a server or client must pass to claim it. The *Profiles* document also defines the JSON and XML encodings and the HTTPS transport. |
| ***Query*** | The operation that asks a server what it offers: operations, object types, its vendor and version, its profiles. |
| ***Result Status***, ***Result Reason*** | How a server answers each batch item: *Success*, *Operation Failed*, *Operation Pending* or *Operation Undone*; and, when it failed, why (*Item Not Found*, *Permission Denied*, *Operation Not Supported*...), with a message for people. |
| **Server-to-client (S2C)** | An operation the server requests and the client answers: *Notify*, *Put*, and, in that direction, *Query*, *Discover Versions* and *Set Endpoint Role*. |
| ***State*** | Where an object is in its life: *Pre-Active*, *Active*, *Deactivated*, *Compromised*, *Destroyed*, *Destroyed Compromised*. |
| **Tag** | The number that says what a field is: `420094` is *Unique Identifier*. Three bytes. The specifications 2.0 to 3.0 define 414 between them. |
| **Test cases** | The example conversations OASIS publishes with each version of KMIP, as XML files. This repository has the 609 of versions 2.0, 2.1 and 3.0 and tests every message of them ([testing.md](testing.md#oasis-test-vectors)). |
| **Transparent key** | A key given as its numbers (the modulus and exponents of RSA, for example) and not as bytes in some format. |
| **TTLV** | Tag, Type, Length, Value: KMIP's binary encoding, and the one every server speaks. |
| ***Unique Identifier*** | The name the server gives an object, by which every later request refers to it. A text the server chooses; a request can also give one of a few fixed values instead, such as the *ID Placeholder*. |

## This project

| Term | Meaning |
|---|---|
| **Battery** | The whole set of checks of a verification: some 620 in each configuration. See *Verification*. |
| **Binding** | The library in another language, built on the C ABI: [Java](java.md), [C#](csharp.md), [C++](cpp.md), [Python](python.md), [Go](go.md), [Node.js](node.md). |
| **C ABI** | The library as a C header and a shared library, `kmipkit_c` ([c-abi.md](c-abi.md)). Everything every other language uses. |
| **Call** | What a method of the client returns: a request being filled, sent with `send()`. `client.create_aes_key(256, KeyPurpose::Encrypt)?.name("k").send()`. |
| **Claims** | What a server's documentation says it supports, written as data, so that a verification can compare it with what it measures ([`verifications/vendors/`](../verifications/README.md#claims)). |
| **Configuration** (of a verification) | One KMIP version over one transport and encoding: "2.1 TTLV/TLS". |
| **Decision record** | A short document that says what was decided and why ([decisions/](decisions/README.md)). |
| **Fake server** | The small KMIP server the tests use, also a program: `kmipkit-test-server` ([testing.md](testing.md#the-fake-server)). It is not a real server. |
| **Generated code** | Code written by `cargo xtask` from the specification's tables or from the Rust source, never by hand ([codegen.md](codegen.md)). |
| **Hint** | The sentence an error carries that says what to check ([diagnostics.md](diagnostics.md)). |
| **`INTEROP` note** | The comment that marks code written because one server departs from the standard ([interop.md](interop.md#marking-code-written-for-a-server)). |
| **Listener** | The part of a program that accepts the connections a server opens to send its own requests (*Put*, *Notify*): a TLS or HTTPS server for KMIP. It can be closed from another thread ([answering the server](rust/server-requests.md)). |
| **Probe** | `kmipkit-probe`: what measures which settings a server needs and writes its server profile, a command and a function in every language ([probe.md](probe.md)). |
| **Request hook** | A function given to a client that sees every request message before it leaves and says to send it, refuse it (kind `REFUSED`, nothing sent) or send it with fields added. Off by default ([request-hook.md](request-hook.md)). |
| **Server profile** | Not a KMIP *Profile*: this library's name for the settings one server product at one version needs, each with why (`profiles::cosmian_kms("5.30.0")`). Chosen per connection; what the connection or a call says comes first ([profiles.md](profiles.md)). |
| **Standard way**, **flexible way** | A verification tries each check with the library as it is by default (strictly KMIP), and only if that fails, with the options that adapt it to a server. The report says which one passed ([interop.md](interop.md#standard-first-flexible-on-request)). |
| **Vendor tables** | What one vendor's product adds to KMIP, as data in `vendors/<vendor>/` ([vendors.md](vendors.md)). |
| **Verification** | Trying everything KMIP defines against a server and writing what it does as a report ([`verifications/`](../verifications/README.md)). |
| **`xtask`** | The repository's own tool: `cargo xtask check`, `codegen`, `ffi`... ([CONTRIBUTING.md](../CONTRIBUTING.md#local-checks)). |
