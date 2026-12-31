# Shortcuts: the short way to write the requests people write most

Every operation of KMIP can be sent from every language as a request with
its fields ([the request form](decisions/0006-request-response-per-operation.md)).
The Rust client also has a short way for each operation, a *call*: one
method that takes what the operation needs, refined by more methods. Each
binding has the same shortcuts, written as its language writes such
things ([decision 0028](decisions/0028-shortcuts-in-every-binding.md)):

| Language | The same request | The whole list, with the Rust name of each |
|---|---|---|
| Rust | `client.create_aes_key(256).name("backups").usage(ENCRYPT \| DECRYPT).send()?` | [rust/shortcuts.md](rust/shortcuts.md) |
| Java | `client.createAesKey(256).name("backups").usage(ENCRYPT \| DECRYPT).send()` | [java/shortcuts.md](java/shortcuts.md) |
| C# | `client.CreateAesKey(256).WithName("backups").WithUsage(Encrypt \| Decrypt).Send()` | [csharp/shortcuts.md](csharp/shortcuts.md) |
| C++ | `client.create_aes_key(256).name("backups").usage(Encrypt \| Decrypt).send()` | [cpp/shortcuts.md](cpp/shortcuts.md) |
| Python | `client.create_aes_key(256, name="backups", usage=ENCRYPT \| DECRYPT)` | [python/shortcuts.md](python/shortcuts.md) |
| Go | `client.CreateAESKey(ctx, 256, kmipkit.WithName("backups"), kmipkit.WithUsage(...))` | [go/shortcuts.md](go/shortcuts.md) |
| Node.js | `await client.createAesKey(256, { name: 'backups', usage: ENCRYPT \| DECRYPT })` | [node/shortcuts.md](node/shortcuts.md) |
| C | `kmip_create_request_set_aes_key(&create, attributes, 256, &error)`, then `kmip_attributes_add_name`, `kmip_attributes_add_usage` | [c/shortcuts.md](c/shortcuts.md) |

A shortcut builds the same request the request form builds: what it sends
is the same, and so is everything that can be done with a request (send it,
put it in a batch, send it without waiting, validate it, preview it). The
request form stays, for every field the shortcuts do not cover.

## What the shortcuts fill

These are the defaults: what a shortcut puts in the request that its
arguments do not say. They are the same in every language.

| Shortcut (Rust) | Operation | What it fills besides its arguments |
|---|---|---|
| `create(object_type)` | *Create* | nothing |
| `create_symmetric_key(algorithm, length)` | *Create* | *Object Type* *Symmetric Key*; the attributes *Cryptographic Algorithm* and *Cryptographic Length*, first in the list |
| `create_aes_key(length)` | *Create* | as `create_symmetric_key`, with the algorithm *AES* |
| `create_key_pair(algorithm, length)` | *Create Key Pair* | *Cryptographic Algorithm* and *Cryptographic Length* in the *Common Attributes* (both keys) |
| `create_aes_key_for(length, purpose)` | *Create* | as `create_aes_key`, and a *Cryptographic Usage Mask*: *Encrypt* and *Decrypt*, or *Wrap Key* and *Unwrap Key* |
| `create_hmac_key(hashing_algorithm, length)` | *Create* | as `create_symmetric_key`, with the HMAC of that hash, and the usage *MAC Generate* and *MAC Verify* |
| `create_rsa_key_pair(length, purpose)` | *Create Key Pair* | as `create_key_pair`, with *RSA*, and the usage of each key: *Sign* and *Verify*, *Decrypt* and *Encrypt*, or *Unwrap Key* and *Wrap Key* |
| `create_ec_key_pair(curve, purpose)` | *Create Key Pair* | *Cryptographic Algorithm* (*EC* to sign, *ECDH* to agree on a secret), the *Cryptographic Length* in the name of the curve and *Cryptographic Domain Parameters* with it; the usage *Sign* and *Verify*, or in both keys *Key Agreement* and *Derive Key* |
| `create_key_pair_of(algorithm)` | *Create Key Pair* | *Cryptographic Algorithm*; *Cryptographic Length* only for Ed25519 and X25519 (256) and Ed448 and X448 (448); the usage *Sign* and *Verify*, in both keys *Key Agreement* and *Derive Key* (X25519, X448), or in both *Key Agreement* (ML-KEM and its hybrids) |
| `register(object)` | *Register* | *Object Type*, read from the object (a *Symmetric Key* object is of type *Symmetric Key*) |
| `register_symmetric_key(algorithm, key, usage)` | *Register* | *Object Type*; the object, with its *Cryptographic Algorithm* and the *Cryptographic Length* of its bytes; the attribute *Cryptographic Usage Mask* |
| `register_private_key(key, usage, passphrase)` | *Register* | as `register_symmetric_key`, with the algorithm and the length read in the key, which goes in PKCS#8, not encrypted |
| `register_public_key(key, usage)` | *Register* | the same, in X.509 (a SubjectPublicKeyInfo) |
| `register_certificate(certificate, usage)` | *Register* | *Object Type*, the object, and the attributes *Cryptographic Usage Mask*, *Certificate Type*, *Certificate Length*, *Cryptographic Algorithm* and *Cryptographic Length*. Not the *Digital Signature Algorithm*, which the certificate has |
| `.name(text)` | the calls that take attributes | the attribute *Name*, of type *Uninterpreted Text String*. Not of a key pair, which is two objects: in KMIP a name is of one object only. A *Name* added to a list of attributes without its type (type 0 in C, Java, C#, Python, Go and Node.js; the argument left out in C++) is the same |
| `.name(private, public)` | *Create Key Pair* | a *Name* in the *Private Key Attributes* and one in the *Public Key Attributes* |
| `.usage(mask)` | *Create*, *Register* | the attribute *Cryptographic Usage Mask* |
| `.usage(private, public)` | *Create Key Pair* | a *Cryptographic Usage Mask* in the *Private Key Attributes* and one in the *Public Key Attributes* |
| `.active()` | *Create*, *Create Key Pair* (both keys), *Register* | an *Activation Date* of one hour ago, so that the object is *Active* as soon as it is made |
| `.attribute(tag)` | *Get Attributes* | an *Attribute Reference* to the attribute of that tag; an *Attribute Reference* given instead of the tag is sent as it is ([a tag or an Attribute Reference](#a-tag-or-an-attribute-reference)) |
| `delete_attribute(id, tag)` | *Delete Attribute* | the same, for the attribute to delete |
| `.first_part()`, `.last_part()` | the cryptographic operations | *Init Indicator* true, *Final Indicator* true |

Every other shortcut copies its arguments into the fields of the same
meaning (`encrypt(id, data)` is the *Unique Identifier* and the *Data* of
*Encrypt*; `.iv(bytes)` is its *IV/Counter/Nonce*).

No shortcut fills the *Cryptographic Parameters*. If the key has none of its own, the request
needs them: KMIP has no default for the *Block Cipher Mode*, and AES-GCM needs an *IV Length*, in
bits (96), and a *Tag Length*, in bytes (16), too (§4.16). Some servers assume them, and others
refuse the request. The [envelope](envelope.md) says them all for the program, and for
the rest there are parameters ready to use for each algorithm:
[Rust](rust/cryptography.md#parameters-ready-to-use),
[C](c/cryptography.md#parameters-ready-to-use),
[Java](java/cryptography.md#parameters-ready-to-use),
[C#](csharp/cryptography.md#parameters-ready-to-use),
[C++](cpp/cryptography.md#parameters-ready-to-use),
[Python](python/cryptography.md#parameters-ready-to-use),
[Go](go/cryptography.md#parameters-ready-to-use),
[Node.js](node/cryptography.md#parameters-ready-to-use).

## Shortcuts in each language

The Rust client has a call for each operation, and from 1.6.0 on so do Java, C#,
C++ and Go. Those that programs write most have refinements of their own; the
others take what Rust's take, and any other field is set with `with` (in Go, in
the request that the function gives). In Python and Node.js the method of each
operation takes every field. C has functions for some requests, and the program
fills the structure of the rest.
[rust/shortcuts.md](rust/shortcuts.md) lists every call and refinement of
the Rust client and says which the bindings have.

### A batch in every language

A batch is the same thing everywhere: requests added one by one, each
giving a receipt; one message; each result asked for with its receipt.
It starts from the client, or the asynchronous pool, that sends it.

| Language | Start | Add | Send | A result |
|---|---|---|---|---|
| Rust | `client.batch()` | `batch.add(&call.into_request())?` | `batch.send()?` | `results.get(&receipt)?` |
| Java | `client.batch()` | `batch.add(call.request())` | `batch.send()` | `results.get(receipt)` |
| C# | `client.Batch()` | `batch.Add(call.Request)` | `batch.Send()` | `results.Get(receipt)` |
| C++ | `client.batch()` | `batch.add(request)`, or `batch.add_<operation>(request)` | `batch.send()` | `results.get(receipt)` |
| Python | `client.batch()` | `batch.create_aes_key(...)`, one method per operation | `client.send_batch(batch)` | `results.get(receipt)` |
| Go | `client.NewBatch()` | `batch.Add(kmipkit.New...Request(...), &response)` | `client.SendBatch(ctx, batch)` | `results.Err(receipt)`, the response already filled |
| Node.js | `client.batch()` | `batch.createAesKey(...)`, one method per operation | `await client.sendBatch(batch)` | `results.get(receipt)` |
| C | `kmip_batch_new(client)` | `kmip_batch_add_<operation>(batch, &request, &receipt, &error)` | `kmip_batch_send(batch, &results, &error)` | `kmip_batch_get_<operation>(results, receipt, &response, &error)` |

Each guide's batches page has the whole of it:
[Rust](rust/batches.md), [Java](java/batches.md), [C#](csharp/batches.md), [C++](cpp/batches.md),
[Python](python/batches.md), [Go](go/batches.md), [Node.js](node/batches.md), [C](c/batches.md).

## Retiring an object

Taking an object out of use takes one or two operations, depending on its
state: KMIP destroys an object only in the Pre-Active or Deactivated state
(KMIP 2.1 §6.1.15), and a Compromised one becomes Destroyed Compromised
(the state model, §4.57), so an Active object is revoked first; and a server
may refuse to revoke an object that is not Active (Eviden KMS 5.30.0, formerly Cosmian KMS,
refuses it for a Pre-Active one, unless the reason is a compromise). So
every language has *retire*, a
convenience of this library over standard operations, not an operation of
KMIP. It sends, each in a message of its own:

1. *Get Attributes* of the object's *State*, unless the program gives the
   state it knows. Only the state is read: an attribute of the answer the
   library cannot read is set aside, whatever the options say;
2. only if the state is *Active*, *Revoke* with the reason given. In KMIP
   3.0 *Revoke* always makes the object Compromised (§6.1.51), so there it is
   *Deactivate*, unless the reason is a compromise (*Key Compromise*, *CA
   Compromise*, *AA Compromise*). KMIP has fewer reasons to deactivate than
   to revoke: the code sent is *Unspecified*, and the message, that of the
   reason or the name of its code (`Superseded`);
3. *Destroy*, whose response it returns.

> [!WARNING]
> **The object is destroyed, and that cannot be undone**: what only that key opens is lost.

An object whose state the server does not give is destroyed without
revoking it. The first request that fails ends the call with its error,
and what was done stays done.

The identifier is the one the server gave, as it gave it: a server of KMIP
3.0 may name its objects by a *Reference*, and take nothing else back. The
*ID Placeholder* and a place in a batch are refused, and nothing is sent:
each request goes in a message of its own, and there is no earlier one that
they could name.

| Language | Retire | The state already known |
|---|---|---|
| Rust | `client.retire(id, reason).send()?` | `.state(State::Active)` |
| Java | `client.retire(id, reason).send()` | `.state(State.ACTIVE)` |
| C# | `client.Retire(id, reason).Send()` | `.WithState(State.Active)` |
| C++ | `client.retire(id, reason)` | `spec::State::Active` as the third argument |
| Python | `client.retire(id, reason.to_item())` | `state=State.ACTIVE` |
| Go | `client.Retire(ctx, id, reason.Item())` | `kmipkit.WithState(kmipkit.StateActive)` |
| Node.js | `await client.retire(id, revocationReason(code))` | `State.ACTIVE` as the third argument |
| C | `kmip_retire(client, &id, reason, 0, &destroyed, &error)` | `KMIP_STATE_ACTIVE` instead of 0 |

The reason is a *Revocation Reason*: `RevocationReason::new(code)` in
Rust; in the bindings an item of that structure, as each makes one: Java
`Structures.revocationReason(code)`, C# `Structures.RevocationReason(code)`, C++ `Structures::revocation_reason(code)`,
Python `RevocationReason(...).to_item()`, Go `kmipkit.RevocationReason{...}.Item()`, Node.js `revocationReason(code)`,
C `kmip_item_revocation_reason`.

### Where retire is

Retire is wherever the shortcuts send something: on every client, on a
client a pool lends, and on every asynchronous pool, where it returns as
the other shortcuts return there (a future, a coroutine, a callback). The
asynchronous pool sends its requests one after the other on one of its
connections, without blocking the caller.

| Language | A client (and one a pool lends) | A synchronous pool itself | An asynchronous pool |
|---|---|---|---|
| Rust | `client.retire(..)` | `pool.get()?.retire(..)`: a pool lends clients and has no calls of its own | `pool.get().await?.retire(..).send().await` (`aio::Pool` lends `aio::Client`s) |
| Java | `client.retire(..)`, `RetireCall<DestroyResponse>` | `pool.get().retire(..)`: as in Rust | `pool.retire(..).send()`, `RetireCall<CompletableFuture<DestroyResponse>>` |
| C# | `client.Retire(..)`, `RetireCall<DestroyResponse>` | `pool.Get().Retire(..)`: as in Rust | `await pool.Retire(..).Send()`, `RetireCall<Task<DestroyResponse>>` |
| C++ | `client.retire(..)`, which sends at once | `pool.get().retire(..)`: as in Rust | `pool.retire(..)`, a `std::future<DestroyResponse>` |
| Python | `client.retire(..)` | `pool.get().retire(..)`: as in Rust | `await pool.retire(..)` |
| Go | `client.Retire(..)` | `pool.Retire(..)`: a Go pool has the methods of a client | `pool.Retire(..)`, which waits for the answer as the pool's other methods do |
| Node.js | `await client.retire(..)` | `await pool.use((client) => client.retire(..))`: as in Rust | `await pool.retire(..)` |
| C | `kmip_retire` | `kmip_pool_get`, then `kmip_retire`: as in Rust | `kmip_async_retire`, whose completion receives a `kmip_destroy_response` |

**Not in a batch.** A batch is one message whose requests the server
carries out in one go, and retire is up to three messages, the second and
third depending on the answer to the first. So it has no request of its
own: Python's `Batch`, which has a method for each shortcut, has no
`retire`, and no `retire` gives anything to `batch.add` in any language.
In a batch, write what retire would send, *Revoke* and then *Destroy*
(of an object you know to be Active), with the requests of their
shortcuts.

### A tag or an Attribute Reference

Rust's `delete_attribute(id, ...)` and `.attribute(...)` of
`get_attributes` take an `impl Into<AttributeReference>`, and every binding
takes the same three forms:

- **a tag**: the *Attribute Reference* to the attribute of that tag, a
  standard one (*State*) or one with a tag of a vendor;
- **the name of a vendor attribute**, its *Vendor Identification* and its
  *Attribute Name* ([vendors.md](vendors.md#vendor-attributes-by-vendor-and-name));
- **an *Attribute Reference* item**, sent as it is.

| Language | A tag | The name of a vendor attribute | An item |
|---|---|---|---|
| Rust | `delete_attribute(id, Tag::State)`, `.attribute(Tag::State)` | `("example", "tier")` | `AttributeReference` |
| C | `kmip_item_attribute_reference(KMIP_TAG_STATE)` | `kmip_item_vendor_attribute_reference("example", "tier")` | built with `kmip_item_structure` |
| Java | `deleteAttribute(id, Tag.STATE)`, `.attribute(Tag.STATE)` | `VendorAttributeName.of("example", "tier")` | `Item` |
| C# | `DeleteAttribute(id, Tag.State)`, `.WithAttribute(Tag.State)` | `("example", "tier")` | `Item` |
| C++ | `delete_attribute(id, Tag::State)`, `.attribute(Tag::State)` | `{"example", "tier"}` | `Item` |
| Python | `delete_attribute(id, Tag.STATE)`, `attribute_references=[Tag.STATE]` | `("example", "tier")` | `Item` |
| Go | `NewDeleteAttributeRequest(id, kmipkit.TagState)`, `WithAttributeReference(kmipkit.TagState)` | `kmipkit.VendorAttributeName{...}` | `*Item` |
| Node.js | `deleteAttribute(id, Tag.STATE)`, `attributeReferences: [Tag.STATE]` | `['example', 'tier']` | `Item` |

## Where the shortcuts are tested

Each binding but that of Node.js checks that the request every shortcut
builds is the one the request form builds: `ShortcutsTest` in Java and C#, `tests/test_shortcuts.cpp` in C++
(some of them), `tests/test_shortcuts.py` in
Python, `shortcuts_test.go` in Go, and the C tests of `crates/kmipkit-ffi`
(`tests/c/abi.c`). Then it sends to the test server of the repository
those of the operations that server carries out
([testing](testing.md#the-fake-server)). A shortcut of an operation it
does not carry out (*Certify*, *Sign*, *MAC*...) is compared with the
request form only, or sent and refused as not supported, which shows that
the message went through. The tests of Node.js send some of them to that
server, and compare none.

A shortcut is the same in every binding: it takes the arguments the Rust
call takes, all of them required, and fills the same defaults. Where a
language adds something, it is a convenience over the same request (an
identifier as a string or an `Id` in Java and C#; `object_type=` for an
object the library does not know, in Python); each binding's page says so.
In one thing Go has less: the data of its cryptographic shortcuts is bytes. The
output of an earlier request of a batch, which the other languages take there
too, is given in the request the shortcut builds
([go/shortcuts.md](go/shortcuts.md#a-field-no-shortcut-covers)).
