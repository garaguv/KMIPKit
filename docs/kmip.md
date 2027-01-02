# What KMIP is, and why a client library

You are here because a key manager or an HSM "speaks KMIP" and an
application has to talk to it. This page says what that means in ten
minutes. The words in *italics* are KMIP's own; the
[glossary](glossary.md) has each of them.

## The problem KMIP solves

An application that encrypts needs keys, and the worst place to keep a key
is next to the data it protects. A **key manager** (or an HSM with a
network interface) keeps the keys somewhere else, under its own access
control and audit, and the application asks it for what it needs: "make me
a key", "encrypt this with key X", "which key is called `payments`?",
"this key is compromised".

Every vendor of such servers had its own way to ask. **KMIP**, the Key
Management Interoperability Protocol, is the standard way: an OASIS
standard that says which requests exist, what each one carries and how it
is written on the wire, so that one client can talk to any server that
implements it.

```mermaid
flowchart LR
    A[Your application] -- "KMIP requests<br/>over TLS" --> S[KMIP server<br/>key manager or HSM]
    S -- "responses" --> A
    S --- K[(Keys, certificates,<br/>secrets)]
```

## What it looks like

A KMIP conversation is requests and responses over a TLS connection,
usually on port 5696, where the client is identified by its certificate
(mutual TLS).

- The server stores **managed objects**: symmetric keys, private and
  public keys, certificates, secret data (a password, a seed), split keys,
  opaque objects. Each has a *Unique Identifier* the server gives it.
- An object has **attributes**: its algorithm and length, what it may be
  used for (the *Cryptographic Usage Mask*), its names, its dates, its
  *State*. *Locate* finds objects by their attributes.
- An object has a **life**: *Pre-Active* when it is made, *Active* when it
  may be used, then *Deactivated* or *Compromised*, and finally
  *Destroyed*. Operations move it along: *Activate*, *Revoke*, *Destroy*.
- The client asks with **operations**. Some manage objects (*Create*,
  *Register*, *Get*, *Locate*, *Re-key*, *Destroy*, the attribute
  operations); some use a key without taking it out of the server
  (*Encrypt*, *Decrypt*, *Sign*, *MAC*, *Derive Key*); some ask the server
  about itself (*Query*, *Discover Versions*).
- A **message** carries one or more operations (a *batch*) and a header
  with the protocol version and, if the server wants them, credentials.

A server implements the part of KMIP it needs: none of the
[servers tested](interop.md#servers-tested) implements all of it. *Query*
says which operations and object types a server offers.

## Versions, encodings and transports

Three things vary between one server and the next, and a client has to
match each:

| | The choices | What servers do |
|---|---|---|
| Version | KMIP 1.0 to 1.4, 2.0, 2.1, and 3.0 (a draft) | A client asks with *Discover Versions* and both use the first of the server's list that the client also has. The 2.x messages are not the 1.x ones, and 3.0 changes the layout again. |
| Encoding | **TTLV**, a binary format of KMIP's own (Tag, Type, Length, Value); **JSON**; **XML** | Every server speaks TTLV: the *Profiles* require it. JSON and XML are the same messages as text, defined by the *Profiles* too; a server may offer them (Eviden KMS 5.30.0, formerly Cosmian KMS, has JSON). |
| Transport | Straight over **TLS** (port 5696), or as **HTTPS** `POST` requests | Every server offers TLS: the *Profiles* require it. HTTPS is a profile a server may offer (Eviden KMS 5.30.0 does, for TTLV and JSON). |

KMIPKit speaks KMIP 2.0, 2.1 and 3.0, the three encodings and both
transports. It does not speak KMIP 1.x
([scope](evaluating/adoption.md#what-it-is-and-what-it-is-not)).

## Requests the server sends

A few operations go the other way: the server asks and the client answers.
*Notify* and *Put* let a server tell a client that an object changed or
hand it a new one. KMIP calls them **server-to-client** operations, and a
client that wants them either lets the server use its connection or
listens for the server to connect. Most applications never need them;
KMIPKit has both ways.

## Why a library, and not the protocol by hand

KMIP is a large standard. The specification this library is generated from
defines 414 tags and 66 enumerations; the three versions differ in what a
field is, whether it is required and where it goes; and each message can
be written in three encodings. A request that is wrong by one type is
refused, and a response that is read wrongly is a wrong key.

A client library does that part once:

- it writes and reads the messages, in whichever version, encoding and
  transport the server has;
- it offers the operations as calls with names (`create_aes_key(256, KeyPurpose::Encrypt)`),
  so that an application never sees a tag;
- it handles what happens around a request: the TLS connection and its
  certificates, a connection that drops, several threads, timeouts;
- it says what went wrong in terms a person can act on.

And servers differ from the standard. What each real server tested does, check by
check, is in [`docs/interop/`](interop/README.md); how KMIPKit deals with a
server that is not strict, without ceasing to be standard for the others,
is in [interop.md](interop.md#standard-first-flexible-on-request).

## What KMIP is not

- **Not a cryptographic library.** KMIP asks a server to encrypt or sign;
  the mathematics happens there. KMIP asks for no
  cipher in the client, beyond its TLS.
- **Not PKCS#11.** PKCS#11 is a programming interface to a token attached
  to the machine; KMIP is a network protocol to a server. An HSM may offer
  both.
- **Not the server's own REST interface.** Many key managers also have an
  API of their own, with features KMIP does not define. KMIP is the part
  that is the same from one vendor to the next.

## The documents that define KMIP

The OASIS documents this project implements, published at <https://docs.oasis-open.org/kmip/>:

| Version | Specification | Profiles | Test cases |
|---|---|---|---|
| 2.0 | KMIP Specification v2.0 (OASIS Standard) | KMIP Profiles v2.0 (OASIS Standard) | KMIP Test Cases v2.0 (Committee Note Draft 02) |
| 2.1 | KMIP Specification v2.1 (OASIS Standard) | KMIP Profiles v2.1 (OASIS Standard) | KMIP Test Cases v2.1 (Committee Note 01) |
| 3.0 | KMIP Specification v3.0 (draft) | KMIP Profiles v3.0 (Committee Specification Draft 02) | KMIP Test Cases v3.0 (Committee Note Draft 01) |

The extracted protocol tables live in [`spec/`](../spec/README.md), and the test vectors in [`tests/vectors/oasis/`](../tests/vectors/oasis/README.md).

## Where to read more

- The [glossary](glossary.md).
- A first request with KMIPKit: the [README](../README.md#basic-example-rust),
  then the guide of your language: [Rust](rust.md), [C](c-abi.md),
  [Java](java.md), [C#](csharp.md), [C++](cpp.md), [Python](python.md), [Go](go.md), [Node.js](node.md).
